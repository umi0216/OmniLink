package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/hashicorp/yamux"

	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/transport/mux"
)

type ConnectivityConfig struct {
	Enabled        bool     `json:"enabled"`
	URLs           []string `json:"urls,omitempty"`
	TURNSecretFile string   `json:"turn_secret_file,omitempty"`
	Interface      string   `json:"interface,omitempty"`
	PortMin        uint16   `json:"port_min,omitempty"`
	PortMax        uint16   `json:"port_max,omitempty"`
}
type nodePath struct {
	session *yamux.Session
	cancel  context.CancelFunc
	observe func() connectivity.Path
}

func nodeMode(n EnrolledNode) string {
	if n.PathMode == "" {
		return "auto"
	}
	return n.PathMode
}

func (g *Gateway) setNodePath(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Mode string `json:"mode"`
	}
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !connectivity.ValidMode(input.Mode) {
		httpx.Error(w, 400, errors.New("不支持的路径模式"))
		return
	}
	if input.Mode != "https" && input.Mode != "auto" && !g.config.Connectivity.Enabled {
		httpx.Error(w, 409, errors.New("此入口尚未启用连接内核"))
		return
	}
	id := r.PathValue("id")
	g.enrollMu.Lock()
	err := g.store.update(func(d *DiskState) error {
		for i := range d.Nodes {
			if d.Nodes[i].ID == id {
				d.Nodes[i].PathMode = input.Mode
				audit(d, "node.path", id+": "+input.Mode)
				return nil
			}
		}
		return errors.New("接入节点不存在")
	})
	if err == nil {
		g.disconnectNode(id)
	}
	g.enrollMu.Unlock()
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

func (g *Gateway) iceSettings(node EnrolledNode) (connectivity.ICEConfig, error) {
	c := connectivity.ICEConfig{URLs: g.config.Connectivity.URLs, Mode: nodeMode(node)}
	if len(c.URLs) > 12 {
		return c, errors.New("too many ICE servers")
	}
	if g.config.Connectivity.TURNSecretFile != "" {
		secret, err := os.ReadFile(g.config.Connectivity.TURNSecretFile)
		if err != nil {
			return c, err
		}
		if len(strings.TrimSpace(string(secret))) < 24 {
			return c, errors.New("TURN secret too short")
		}
		expires := time.Now().Add(10 * time.Minute)
		if g.plane != nil && g.plane.active {
			if !g.plane.cached() {
				return c, errors.New("TURN signing authority expired")
			}
			if until := g.plane.until(); until.Before(expires) {
				expires = until
			}
		}
		c.Username = strconv.FormatInt(expires.Unix(), 10) + ":" + node.ID
		mac := hmac.New(sha1.New, []byte(strings.TrimSpace(string(secret)))) // TURN REST credential format.
		_, _ = mac.Write([]byte(c.Username))
		c.Credential = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	return c, nil
}

func (g *Gateway) pathFailed(id string, err error) {
	if err == nil {
		return
	}
	// Store bounded, non-secret diagnostics; SDP, ICE passwords and TURN
	// credentials are never included in errors produced by this layer.
	message := err.Error()
	if len(message) > 300 {
		message = message[:300]
	}
	g.mu.Lock()
	g.pathErrors[id] = message
	g.mu.Unlock()
}

func (g *Gateway) connectNodePath(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("节点身份无效"))
		return
	}
	if !g.config.Connectivity.Enabled || nodeMode(node) == "https" {
		httpx.Error(w, 409, errors.New("HTTPS 模式"))
		return
	}
	g.mu.Lock()
	base := g.reverse[node.ID]
	if nodeMode(node) == "auto" && time.Now().Before(g.pathCooldown[node.ID]) {
		g.mu.Unlock()
		httpx.Error(w, 409, errors.New("路径恢复观察期，暂用 HTTPS 中继"))
		return
	}
	if base == nil || base.session.IsClosed() || g.pathPending[node.ID] || len(g.pathPending) >= 16 {
		g.mu.Unlock()
		httpx.Error(w, 409, errors.New("节点未连接或已有路径协商"))
		return
	}
	g.pathPending[node.ID] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.pathPending, node.ID); g.mu.Unlock() }()
	cfg, err := g.iceSettings(node)
	if err != nil {
		httpx.Error(w, 503, errors.New("ICE 配置不可用"))
		g.pathFailed(node.ID, errors.New("ICE 配置不可用"))
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(128 << 10)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	active := g.plane != nil && g.plane.active
	if !active {
		go func() {
			select {
			case <-base.session.CloseChan():
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	setup, stopSetup := context.WithTimeout(ctx, 35*time.Second)
	defer stopSetup()
	if err = wsjson.Write(setup, ws, cfg); err != nil {
		return
	}
	cfg.Interface = g.config.Connectivity.Interface
	cfg.PortMin = g.config.Connectivity.PortMin
	cfg.PortMax = g.config.Connectivity.PortMax
	key, err := connectivity.NewKey()
	if err != nil {
		return
	}
	a, err := connectivity.NewICE(cfg)
	if err != nil {
		g.pathFailed(node.ID, errors.New("创建 ICE 路径失败"))
		return
	}
	defer a.Close()
	description, err := connectivity.Gather(setup, a, key.Public())
	if err != nil {
		g.pathFailed(node.ID, errors.New("收集 ICE 候选失败"))
		return
	}
	if err = wsjson.Write(setup, ws, description); err != nil {
		return
	}
	var remote connectivity.Description
	if err = wsjson.Read(setup, ws, &remote); err != nil {
		return
	}
	if err = connectivity.AddRemote(a, remote); err != nil {
		g.pathFailed(node.ID, errors.New("节点候选无效"))
		return
	}
	ic, err := a.Accept(setup, remote.Ufrag, remote.Password)
	if err != nil {
		g.pathFailed(node.ID, errors.New("ICE 建联超时或失败"))
		return
	}
	tunnel, err := connectivity.NewWireGuard(ic, key, remote.PublicKey, true)
	if err != nil {
		g.pathFailed(node.ID, errors.New("WireGuard 初始化失败"))
		return
	}
	defer tunnel.Close()
	listener, err := tunnel.Net.ListenTCPAddrPort(netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
	if err != nil {
		return
	}
	defer listener.Close()
	stopListener := context.AfterFunc(setup, func() { _ = listener.Close() })
	defer stopListener()
	conn, err := listener.Accept()
	if err != nil {
		g.pathFailed(node.ID, errors.New("WireGuard 业务握手失败"))
		return
	}
	defer conn.Close()
	stopListener()
	sess, err := yamux.Client(conn, mux.Config())
	if err != nil {
		return
	}
	defer sess.Close()
	// A round trip over the encrypted business connection proves that the
	// remote peer possesses its WG key before this path can carry requests.
	if _, err = sess.Ping(); err != nil {
		g.pathFailed(node.ID, errors.New("WireGuard 路径验证失败"))
		return
	}
	go func() {
		if stream, err := sess.AcceptStream(); err == nil {
			_ = stream.Close()
			_ = sess.Close()
		}
	}()
	since := time.Now()
	path := &nodePath{session: sess, cancel: cancel, observe: func() connectivity.Path { return connectivity.Observe(a, ic, description.Ufrag, since) }}
	g.enrollMu.Lock()
	_, valid := g.enrolledIdentity(r)
	g.mu.Lock()
	if !valid || (!active && (g.reverse[node.ID] != base || base.session.IsClosed())) {
		g.mu.Unlock()
		g.enrollMu.Unlock()
		return
	}
	g.paths[node.ID] = path
	delete(g.pathErrors, node.ID)
	t := g.reverseTransports[node.ID]
	g.mu.Unlock()
	g.enrollMu.Unlock()
	if t != nil {
		t.CloseIdleConnections()
	}
	g.wakeProbes()
	defer func() {
		g.mu.Lock()
		if g.paths[node.ID] == path {
			delete(g.paths, node.ID)
		}
		current := g.reverseTransports[node.ID]
		g.mu.Unlock()
		if current != nil {
			current.CloseIdleConnections()
		}
		g.wakeProbes()
	}()
	stopSetup()
	// The authenticated signaling socket also bounds the path lifetime. A
	// periodic application heartbeat keeps proxy timeouts and revocation live.
	readCtx := ws.CloseRead(ctx)
	var signalingDone <-chan struct{} = readCtx.Done()
	if active {
		signalingDone = nil
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-signalingDone:
			return
		case <-sess.CloseChan():
			g.retireNodePath(node.ID, path)
			return
		case <-ticker.C:
			pingCtx, done := context.WithTimeout(ctx, 5*time.Second)
			err = ws.Ping(pingCtx)
			done()
			if err != nil && !active {
				return
			}
		}
	}
}

func openMuxStream(ctx context.Context, s *yamux.Session) (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	done := make(chan result)
	go func() {
		c, err := s.OpenStream()
		select {
		case done <- result{c, err}:
		case <-ctx.Done():
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	select {
	case r := <-done:
		return r.c, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (g *Gateway) dialNodeStream(ctx context.Context, id string) (net.Conn, error) {
	conn, err := g.dialLocalNodeStream(ctx, id)
	if err != nil && g.plane != nil && g.plane.active && g.plane.cached() {
		for _, n := range g.store.snapshot().Nodes {
			if n.ID == id && nodeMode(n) != "auto" && nodeMode(n) != "https" {
				return nil, err
			}
		}
		return g.plane.remoteNodeStream(ctx, id)
	}
	return conn, err
}
func (g *Gateway) dialLocalNodeStream(ctx context.Context, id string) (net.Conn, error) {
	mode := "auto"
	for _, n := range g.store.snapshot().Nodes {
		if n.ID == id {
			mode = nodeMode(n)
			break
		}
	}
	g.mu.RLock()
	path, base := g.paths[id], g.reverse[id]
	g.mu.RUnlock()
	if path != nil && !path.session.IsClosed() && mode != "https" {
		c, err := openMuxStream(ctx, path.session)
		if err == nil {
			return &nodePathConn{Conn: c, path: path}, nil
		}
		if ctx.Err() == nil {
			g.retireNodePath(id, path)
		}
		if mode != "auto" {
			return nil, err
		}
	}
	if mode != "auto" && mode != "https" {
		return nil, errors.New("指定路径不可用，强制模式禁止 HTTPS 回退")
	}
	if base == nil || base.session.IsClosed() {
		return nil, errors.New("node is offline")
	}
	return openMuxStream(ctx, base.session)
}

func (m *ClientManager) maintainPaths(ctx context.Context, state clientIdentity, client *http.Client, headers http.Header) {
	for ctx.Err() == nil {
		_ = m.servePath(ctx, state, client, headers)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
func (m *ClientManager) servePath(ctx context.Context, state clientIdentity, client *http.Client, headers http.Header) error {
	ws, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(state.GatewayURL, "https")+"/node-api/path", &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers})
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(128 << 10)
	setup, stopSetup := context.WithTimeout(ctx, 35*time.Second)
	defer stopSetup()
	var cfg connectivity.ICEConfig
	if err = wsjson.Read(setup, ws, &cfg); err != nil {
		return err
	}
	key, err := connectivity.NewKey()
	if err != nil {
		return err
	}
	a, err := connectivity.NewICE(cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	description, err := connectivity.Gather(setup, a, key.Public())
	if err != nil {
		return err
	}
	if err = wsjson.Write(setup, ws, description); err != nil {
		return err
	}
	var remote connectivity.Description
	if err = wsjson.Read(setup, ws, &remote); err != nil {
		return err
	}
	if err = connectivity.AddRemote(a, remote); err != nil {
		return err
	}
	ic, err := a.Dial(setup, remote.Ufrag, remote.Password)
	if err != nil {
		return err
	}
	tunnel, err := connectivity.NewWireGuard(ic, key, remote.PublicKey, false)
	if err != nil {
		return err
	}
	defer tunnel.Close()
	conn, err := tunnel.Net.DialContextTCPAddrPort(setup, netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
	if err != nil {
		return err
	}
	defer conn.Close()
	sess, err := yamux.Server(conn, mux.Config())
	if err != nil {
		return err
	}
	defer sess.Close()
	stopSetup()
	readCtx := ws.CloseRead(ctx)
	closeContext := readCtx
	if state.ActiveActive {
		closeContext = ctx
	}
	stop := context.AfterFunc(closeContext, func() { _ = sess.Close() })
	defer stop()
	if state.ActiveActive {
		watch, done := context.WithCancel(ctx)
		defer done()
		go func() {
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-watch.Done():
					return
				case <-ticker.C:
					if !m.onlineLease.Valid(time.Now()) {
						sess.Close()
						return
					}
				}
			}
		}()
	}
	ahttp := m.localAgent(state)
	defer ahttp.client.CloseIdleConnections()
	srv := httpx.Server("", ahttp.Handler())
	defer srv.Close()
	return srv.Serve(sess)
}

// Decode only the safe node view returned by the gateway heartbeat.
func heartbeatNode(body io.Reader) (NodeView, error) {
	var response struct {
		Node NodeView `json:"node"`
	}
	err := json.NewDecoder(io.LimitReader(body, 32<<10)).Decode(&response)
	return response.Node, err
}

func pathSummary(n NodeView) string {
	if n.Connection != "" {
		return n.Connection
	}
	return fmt.Sprintf("HTTPS (%s)", n.PathMode)
}
