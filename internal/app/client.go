package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"stunturn/internal/observability"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"stunturn/internal/authorization"
	"stunturn/internal/certificates"
	"stunturn/internal/cluster"
	"stunturn/internal/control"
	"stunturn/internal/httpx"
	"stunturn/internal/ingress"
	"stunturn/internal/node"
	"stunturn/internal/operations"
	"stunturn/internal/routing"
	"stunturn/internal/security"
	"stunturn/internal/storage"
	"stunturn/internal/transport/mux"
	"stunturn/internal/webui"
)

type ClientConfig struct {
	CertificateHelper      string            `json:"certificate_helper,omitempty"`
	NetworkSocket          string            `json:"network_socket,omitempty"`
	CoordinatorConnections int               `json:"coordinator_connections,omitempty"`
	Capabilities           *NodeCapabilities `json:"capabilities,omitempty"`
	Operations             OperationsConfig  `json:"operations,omitempty"`
	Listen                 string            `json:"listen"`
	StatePath              string            `json:"state_path"`
	Certificate            string            `json:"certificate"`
	PrivateKey             string            `json:"private_key"`
	Username               string            `json:"username,omitempty"`
	AccountPath            string            `json:"account_path,omitempty"`
	PasswordSalt           string            `json:"password_salt"`
	PasswordHash           string            `json:"password_hash"`
}
type clientIdentity struct {
	localRendezvous bool                  // Freshly negotiated, process-local capability; never a persisted authorization.
	ActiveActive    bool                  `json:"active_active,omitempty"`
	Coordinators    []CoordinatorEndpoint `json:"coordinators,omitempty"`
	IdentityKey     []byte                `json:"identity_key"`
	GatewayURL      string                `json:"gateway_url,omitempty"`
	Pin             string                `json:"pin,omitempty"`
	NodeID          string                `json:"node_id,omitempty"`
	Name            string                `json:"name,omitempty"`
	Token           string                `json:"token,omitempty"`
}
type ClientManager struct {
	raftMemberID       string // immutable local configuration; never assigned by ordinary enrollment
	issueCSR           func(context.Context, certificates.Source, string, string) (string, error)
	gateway            *Gateway
	panelListen        string
	certificateCatalog func() []Certificate
	certs              *certificateRuntime
	ipsecAvailable     atomic.Bool
	domainCache        *routing.Cache
	domainCacheError   error
	native             *nativeMesh
	meshMu             sync.RWMutex
	meshDomains        map[string]*nativeMesh
	frames             *frameNetworks
	bindings           *bindingStore
	// Process-local dial dependency; never configurable over the node API.
	exitDial      func(context.Context, string, string) (net.Conn, error)
	onlineLease   authorization.Lease
	roles         node.Roles
	plane         *nodePlane
	cluster       *cluster.Node
	ingresses     *ingress.Manager
	peering       *peerClient
	operations    *operations.Node
	config        ClientConfig
	auth          *consoleAuth
	mu            sync.RWMutex
	joinMu        sync.Mutex
	identity      clientIdentity
	connected     bool
	message       string
	lastConnected time.Time
	lastHeartbeat time.Time
	cancelLink    context.CancelFunc
	generation    uint64
	wake          chan struct{}
	pathView      NodeView
	online        map[string]bool
}

func NewClientManager(c ClientConfig) (*ClientManager, error) {
	if c.CoordinatorConnections < 0 || c.CoordinatorConnections > 64 {
		return nil, errors.New("coordinator_connections must be 1–64, or 0 for default")
	}
	if c.StatePath == "" || c.Certificate == "" || c.PrivateKey == "" || len(c.PasswordSalt) < 16 || len(c.PasswordHash) != 64 {
		return nil, errors.New("client requires state, TLS certificate and password hash")
	}
	if _, err := hex.DecodeString(c.PasswordHash); err != nil {
		return nil, err
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return nil, err
	}
	m := &ClientManager{config: c, auth: newConsoleAuth(GatewayConfig{Username: c.Username, PasswordSalt: c.PasswordSalt, PasswordHash: c.PasswordHash}), wake: make(chan struct{}, 1), message: "尚未加入集群", online: map[string]bool{}}
	m.auth.cookieName = "st_client_session"
	if err := m.auth.loadAccount(c.AccountPath, c.StatePath); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(c.StatePath)
	if err == nil {
		if err = json.Unmarshal(data, &m.identity); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(m.identity.IdentityKey) == 0 {
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		m.identity.IdentityKey = key
		if err = storage.WriteJSON(c.StatePath, m.identity); err != nil {
			return nil, err
		}
	}
	if len(m.identity.IdentityKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid stored client identity")
	}
	m.operations, err = operations.New(c.Operations)
	if err != nil {
		return nil, err
	}
	m.peering, err = newPeerClient(c.StatePath + ".services.json")
	if err != nil {
		return nil, err
	}
	m.bindings, err = openBindings(c.StatePath + ".bindings.json")
	if err != nil {
		return nil, err
	}
	// A damaged runtime alias cache disables routed DNS admission, not Mesh or
	// unrelated services. It never permits a silent physical resolver fallback.
	m.domainCache, m.domainCacheError = routing.OpenCache(c.StatePath + ".dns-routes.json")
	m.native, err = openNativeMesh(c.StatePath + ".mesh.json")
	if err != nil {
		return nil, err
	}
	if err = m.openMeshDomains(); err != nil {
		return nil, err
	}
	m.frames, err = openFrameNetworks(c.StatePath + ".frames.json")
	if err != nil {
		return nil, err
	}
	m.certs, err = openCertificateRuntime(c.StatePath + ".certificates.json")
	if err != nil {
		m.certs = nil
		slog.Error("certificate store unavailable; identity and network remain active", "error", err)
	}
	m.ingresses, err = newIngressManager(m)
	if err != nil {
		return nil, err
	}
	return m, nil
}
func (m *ClientManager) snapshot() clientIdentity {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v := m.identity
	v.IdentityKey = append([]byte(nil), v.IdentityKey...)
	v.Coordinators = append([]CoordinatorEndpoint(nil), v.Coordinators...)
	return v
}
func (m *ClientManager) notify() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}
func (m *ClientManager) state(w http.ResponseWriter, r *http.Request) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	httpx.Reply(w, 200, map[string]any{"capabilities": m.capabilities(), "joined": m.identity.Token != "", "gateway_url": m.identity.GatewayURL, "node_id": m.identity.NodeID, "name": m.identity.Name,
		"connected": m.connected, "message": m.message, "last_connected_at": m.lastConnected, "last_heartbeat_at": m.lastHeartbeat, "connection": pathSummary(m.pathView), "path": m.pathView.Path, "path_mode": m.pathView.PathMode, "path_error": m.pathView.PathError})
}
func (m *ClientManager) join(w http.ResponseWriter, r *http.Request) {
	var input struct {
		GatewayURL string `json:"gateway_url"`
		Code       string `json:"code"`
		Name       string `json:"name"`
	}
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	origin, err := security.NormalizeOrigin(input.GatewayURL)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	input.Code = strings.TrimSpace(input.Code)
	pin, err := joinPin(input.Code)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if input.Name == "" || len(input.Name) > 100 {
		httpx.Error(w, 400, errors.New("请填写 1–100 字节的节点名称"))
		return
	}
	m.joinMu.Lock()
	defer m.joinMu.Unlock()
	state := m.snapshot()
	client, err := security.PinnedClient(origin, pin)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	defer client.CloseIdleConnections()
	key := ed25519.PrivateKey(state.IdentityKey)
	payload, _ := json.Marshal(enrollmentRequest{Code: input.Code, Name: input.Name, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), Proof: ed25519.Sign(key, []byte("stunturn-enroll-v1:"+input.Code))})
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", origin+"/node-api/enroll", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		httpx.Error(w, 502, errors.New("连接协调入口失败，请检查地址、证书指纹和网络："+err.Error()))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var message struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&message)
		if message.Error == "" {
			message.Error = "协调入口拒绝注册，请重新生成入网码"
		}
		httpx.Error(w, 400, errors.New(message.Error))
		return
	}
	var joined enrollmentResponse
	if err = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&joined); err != nil || !namePattern.MatchString(joined.NodeID) || len(joined.Token) < 32 {
		httpx.Error(w, 502, errors.New("协调入口返回的节点身份无效"))
		return
	}
	state.GatewayURL = origin
	state.Pin = pin
	state.NodeID = joined.NodeID
	state.Name = joined.Name
	state.Token = joined.Token
	if err = storage.WriteJSON(m.config.StatePath, state); err != nil {
		httpx.Error(w, 500, errors.New("保存节点身份失败，可用同一入网码重试"))
		return
	}
	m.mu.Lock()
	m.identity = state
	m.pathView = NodeView{}
	m.generation++
	m.online = map[string]bool{}
	if m.cancelLink != nil {
		m.cancelLink()
	}
	m.connected = false
	m.message = "注册成功，正在建立连接"
	m.mu.Unlock()
	m.notify()
	httpx.Reply(w, 200, map[string]string{"node_id": joined.NodeID, "name": joined.Name})
}
func (m *ClientManager) reconnect(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.pathView = NodeView{}
	m.generation++
	m.online = map[string]bool{}
	if m.cancelLink != nil {
		m.cancelLink()
	}
	m.connected = false
	m.message = "正在重新连接"
	m.mu.Unlock()
	m.notify()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (m *ClientManager) forget(w http.ResponseWriter, r *http.Request) {
	m.joinMu.Lock()
	defer m.joinMu.Unlock()
	previous := m.snapshot()
	next := clientIdentity{IdentityKey: previous.IdentityKey, Name: previous.Name}
	if err := storage.WriteJSON(m.config.StatePath, next); err != nil {
		httpx.Error(w, 500, errors.New("清除接入信息失败"))
		return
	}
	m.mu.Lock()
	m.identity = next
	m.pathView = NodeView{}
	m.generation++
	m.online = map[string]bool{}
	if m.cancelLink != nil {
		m.cancelLink()
	}
	m.connected = false
	m.message = "已清除本机接入信息"
	m.mu.Unlock()
	m.notify()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (m *ClientManager) Handler() http.Handler {
	mux := http.NewServeMux()
	if m.plane != nil {
		mux.Handle(control.InternalPrefix, m.plane)
	}
	if m.cluster != nil {
		mux.Handle("GET /cluster/transport", m.cluster)
	}
	web := webui.Files()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/client.html"
		http.FileServer(http.FS(web)).ServeHTTP(w, r2)
	})
	for _, prefix := range []string{"node", "shared", "vendor", "console"} {
		mux.Handle("GET /"+prefix+"/", http.FileServer(http.FS(web)))
	}
	for _, file := range []string{"client.js", "client.css", "style.css", "ingresses.js"} {
		mux.Handle("GET /"+file, http.FileServer(http.FS(web)))
	}
	protected := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			s, ok := m.auth.get(r)
			if !ok {
				httpx.Error(w, 401, errors.New("请先登录内网面板"))
				return
			}
			if r.Method != "GET" && !mutationOK(r, s) {
				httpx.Error(w, 403, errors.New("请求验证失败"))
				return
			}
			handler(w, r)
		}
	}
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) || !m.auth.allowLogin(r) {
			httpx.Error(w, 429, errors.New("登录尝试过于频繁"))
			return
		}
		var input struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := httpx.Decode(w, r, &input); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		s, valid := m.auth.login(w, input.Username, input.Password)
		if !valid {
			httpx.Error(w, 401, errors.New("用户名或密码不正确"))
			return
		}
		httpx.Reply(w, 200, map[string]string{"csrf_token": s.CSRF, "username": m.auth.user()})
	})
	mux.HandleFunc("GET /api/session", protected(func(w http.ResponseWriter, r *http.Request) {
		s, _ := m.auth.get(r)
		httpx.Reply(w, 200, map[string]string{"csrf_token": s.CSRF, "username": m.auth.user()})
	}))
	mux.HandleFunc("POST /api/logout", protected(func(w http.ResponseWriter, r *http.Request) {
		m.auth.logout(w, r)
		httpx.Reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET /api/account", protected(m.auth.accountAPI))
	mux.HandleFunc("PUT /api/account", protected(m.auth.accountAPI))
	mux.HandleFunc("GET /api/profile", protected(m.profileAPI))
	mux.HandleFunc("PUT /api/profile", protected(m.profileAPI))
	mux.HandleFunc("GET /api/state", protected(m.state))
	mux.HandleFunc("GET /api/logs", protected(observability.Handler))
	mux.HandleFunc("GET /api/topology", protected(m.topologyAPI))
	mux.HandleFunc("GET /api/frames", protected(m.framesAPI))
	mux.HandleFunc("POST /api/frames", protected(m.framesAPI))
	mux.HandleFunc("POST /api/frames/{operation}", protected(m.framesAPI))
	mux.HandleFunc("GET /api/mesh", protected(m.meshAPI))
	mux.HandleFunc("POST /api/mesh", protected(m.meshAPI))
	mux.HandleFunc("POST /api/mesh/{operation}", protected(m.meshAPI))
	for _, method := range []string{"GET", "POST", "DELETE"} {
		mux.HandleFunc(method+" /api/mesh-domains", protected(m.meshDomainsAPI))
		mux.HandleFunc(method+" /api/mesh-domains/{id}", protected(m.meshDomainsAPI))
	}
	mux.HandleFunc("GET /api/network", protected(m.networkAPI))
	mux.HandleFunc("POST /api/network/{operation}", protected(m.networkAPI))
	mux.HandleFunc("GET /api/cluster", protected(func(w http.ResponseWriter, r *http.Request) {
		if m.cluster == nil {
			httpx.Reply(w, 200, map[string]any{"enabled": false})
			return
		}
		var store *StateStore
		if m.plane != nil {
			store = m.plane.store
		}
		httpx.Reply(w, 200, namedClusterStatus(m.cluster.Status(), m, store))
	}))
	for _, method := range []string{"GET", "POST"} {
		mux.HandleFunc(method+" /api/ingresses", protected(m.ingressAPI))
	}
	for _, method := range []string{"PUT", "DELETE"} {
		mux.HandleFunc(method+" /api/ingresses/{id}", protected(m.ingressAPI))
	}
	mux.HandleFunc("POST /api/services/{id}/publish", protected(m.publishLocalService))
	mux.HandleFunc("PUT /api/services/{id}", protected(m.updatePrivateService))
	mux.HandleFunc("GET /api/private-access", protected(m.privateAccessAPI))
	mux.HandleFunc("POST /api/private-access", protected(m.privateAccessAPI))
	mux.HandleFunc("GET /api/bindings/options", protected(m.bindingOptions))
	mux.HandleFunc("POST /api/bindings/plan", protected(m.planBinding))
	mux.HandleFunc("POST /api/bindings/import", protected(m.importResourceBinding))
	mux.HandleFunc("GET /api/bindings", protected(m.bindingAPI))
	mux.HandleFunc("POST /api/bindings", protected(m.bindingAPI))
	mux.HandleFunc("PUT /api/bindings/{id}", protected(m.bindingAPI))
	mux.HandleFunc("DELETE /api/bindings/{id}", protected(m.bindingAPI))
	for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
		mux.HandleFunc(method+" /api/tls", protected(m.certificatesAPI))
		mux.HandleFunc(method+" /api/tls/{id}", protected(m.certificatesAPI))
		mux.HandleFunc(method+" /api/panel", protected(m.panelAPI))
		mux.HandleFunc(method+" /api/panel/{id}", protected(m.panelAPI))
	}
	mux.HandleFunc("GET /api/system", protected(m.systemStatus))
	mux.HandleFunc("GET /api/server-firewall", protected(m.serverFirewallAPI))
	mux.HandleFunc("POST /api/server-firewall/{operation}", protected(m.serverFirewallAPI))
	mux.HandleFunc("GET /api/services", protected(m.localServices))
	mux.HandleFunc("POST /api/services", protected(m.localServices))
	mux.HandleFunc("DELETE /api/services/{id}", protected(m.localServices))
	mux.HandleFunc("POST /api/join", protected(m.join))
	mux.HandleFunc("POST /api/reconnect", protected(m.reconnect))
	mux.HandleFunc("POST /api/forget", protected(m.forget))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !m.roles.Has("gateway") && stringsHasPrefix(r.URL.Path, "/api/ingresses") {
			http.NotFound(w, r)
			return
		}
		if !m.roles.Has("agent") && (stringsHasPrefix(r.URL.Path, "/api/private-access") || stringsHasPrefix(r.URL.Path, "/api/bindings") || stringsHasPrefix(r.URL.Path, "/api/services") || stringsHasPrefix(r.URL.Path, "/api/ingresses") || r.URL.Path == "/api/join" || r.URL.Path == "/api/reconnect" || r.URL.Path == "/api/forget") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		mux.ServeHTTP(w, r)
	})
}
func (m *ClientManager) serveLink(ctx context.Context, state clientIdentity, generation uint64) error {
	client, err := security.PinnedClient(state.GatewayURL, state.Pin)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	headers := http.Header{"Authorization": []string{"Bearer " + state.Token}, "X-Node-ID": []string{state.NodeID}}
	ws, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(state.GatewayURL, "https")+"/node-api/connect", &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers})
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	conn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	ws.SetReadLimit(1 << 20)
	sess, err := yamux.Server(conn, mux.Config())
	if err != nil {
		return err
	}
	defer sess.Close()
	a := m.localAgent(state)
	srv := httpx.Server("", a.Handler())
	defer srv.Close()
	defer a.client.CloseIdleConnections()
	m.onlineState(state.GatewayURL, generation, true)
	defer m.onlineState(state.GatewayURL, generation, false)
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	if !state.ActiveActive {
		peersDone := make(chan struct{})
		go func() { defer close(peersDone); m.maintainPeers(hbCtx, state, client, headers) }()
		defer func() { hbCancel(); <-peersDone }()
		pathsDone := make(chan struct{})
		go func() { defer close(pathsDone); m.maintainPaths(hbCtx, state, client, headers) }()
		defer func() { hbCancel(); <-pathsDone }()
	}
	var lease authorization.Lease
	if state.ActiveActive {
		now := time.Now()
		_ = lease.Confirm(0, now, now.Add(10*time.Second), now, 10*time.Minute)
		go func() {
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-ticker.C:
					if !lease.Valid(time.Now()) {
						sess.Close()
						return
					}
				}
			}
		}()
	}
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			reqCtx, cancel := context.WithTimeout(hbCtx, 8*time.Second)
			req, _ := http.NewRequestWithContext(reqCtx, "POST", state.GatewayURL+"/node-api/heartbeat", nil)
			req.Header = headers.Clone()
			resp, err := client.Do(req)
			var view NodeView
			revoked := false
			if err == nil {
				view, _ = heartbeatNode(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != 200 {
					err = errors.New("heartbeat rejected")
					revoked = resp.StatusCode == 401 || resp.StatusCode == 403
				}
			}
			cancel()
			if err == nil && state.ActiveActive {
				err = lease.Confirm(0, view.AuthorizationIssued, view.AuthorizationUntil, time.Now(), 10*time.Minute)
			}
			if err != nil && (!state.ActiveActive || revoked) {
				_ = sess.Close()
				return
			}
			m.mu.Lock()
			if m.generation == generation && err == nil {
				m.lastHeartbeat = time.Now()
				m.pathView = view
			}
			m.mu.Unlock()
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return srv.Serve(sess)
}
func (m *ClientManager) maintain(ctx context.Context) {
	networkCtx, networkCancel := context.WithCancel(ctx)
	networkDone := make(chan struct{})
	go func() { defer close(networkDone); m.maintainNetwork(networkCtx) }()
	meshDone := make(chan struct{})
	go func() { defer close(meshDone); m.maintainMesh(networkCtx) }()
	frameDone := make(chan struct{})
	go func() { defer close(frameDone); m.maintainFrames(networkCtx) }()
	defer func() { networkCancel(); <-networkDone; <-meshDone; <-frameDone }()
	for ctx.Err() == nil {
		m.mu.Lock()
		state := m.identity
		generation := m.generation
		if state.Token == "" {
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-m.wake:
			}
			continue
		}
		linkCtx, cancel := context.WithCancel(ctx)
		m.cancelLink = cancel
		m.message = "正在连接协调入口"
		m.mu.Unlock()
		state = m.selectCoordinator(linkCtx, state, generation)
		var err error
		if state.ActiveActive {
			err = m.maintainUnified(linkCtx, state, generation)
		} else {
			err = m.serveLink(linkCtx, state, generation)
		}
		wasCanceled := linkCtx.Err() != nil
		cancel()
		m.mu.Lock()
		if m.generation == generation {
			m.connected = false
			m.message = "连接已断开，正在自动重连"
			if err != nil && !wasCanceled {
				detail := err.Error()
				if len(detail) > 500 {
					detail = detail[:500]
				}
				m.message = "连接失败，正在重试：" + detail
			}
		}
		m.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if err != nil && !wasCanceled {
			slog.Warn("node tunnel interrupted", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-time.After(3 * time.Second):
		}
	}
}
func RunClient(ctx context.Context, c ClientConfig) error {

	m, err := NewClientManager(c)
	if err != nil {
		return err
	}
	if err := observability.Local.Open(filepath.Join(filepath.Dir(c.StatePath), "logs")); err != nil {
		slog.Warn("local log persistence unavailable", "error", err)
	}
	return m.run(ctx)
}
func (m *ClientManager) run(ctx context.Context) error {
	c := m.config
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if m.roles.Has("agent") {
		go m.maintain(ctx)
	}
	if m.roles.Has("gateway") && m.roles.Has("agent") {
		go func() {
			if err := m.ingresses.Run(ctx); err != nil {
				slog.Error("ingress startup failed", "error", err)
			}
		}()
	}
	certificate, err := tls.LoadX509KeyPair(c.Certificate, c.PrivateKey)
	if err != nil {
		return err
	}
	if m.certs != nil {
		go m.maintainCertificates(ctx)
	}
	listener, err := tls.Listen("tcp", c.Listen, m.panelTLS(certificate))
	if err != nil {
		return err
	}
	srv := httpx.Server(c.Listen, m.panelGuard(m.Handler()))
	go func() { <-ctx.Done(); _ = srv.Close(); _ = listener.Close() }()
	slog.Info("node panel starting", "listen", c.Listen)
	err = srv.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}
