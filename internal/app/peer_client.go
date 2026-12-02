package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/pion/ice/v4"

	"stunturn/internal/access"
	"stunturn/internal/authorization"
	"stunturn/internal/connectivity"
	"stunturn/internal/egress"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"stunturn/internal/storage"
	"stunturn/internal/transport/budget"
	"stunturn/internal/transport/pathquality"
	"stunturn/internal/transport/stream"
)

type peerClient struct {
	addressFences []addressFenceAck
	httpSequences map[string]*atomic.Uint64
	budgets       map[string]*budget.Pool
	rules         map[string]PeerRule
	leases        map[string]*authorization.Lease
	leaseMode     bool
	mu            sync.Mutex
	file          string
	services      []TCPService
	statuses      map[string]PeerStatus
	wake          chan struct{}
}

func newPeerClient(file string) (*peerClient, error) {
	p := &peerClient{rules: map[string]PeerRule{}, leases: map[string]*authorization.Lease{}, file: file, services: []TCPService{}, statuses: map[string]PeerStatus{}, wake: make(chan struct{}, 1)}
	data, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(data, &p.services)
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, s := range p.services {
		if err := validateTCPService(s); err != nil {
			return nil, err
		}
	}
	return p, nil
}
func (p *peerClient) report() peerReport {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := peerReport{Services: append([]TCPService{}, p.services...), Statuses: []PeerStatus{}}
	r.AddressFences = append([]addressFenceAck(nil), p.addressFences...)
	for _, s := range p.statuses {
		r.Statuses = append(r.Statuses, s)
	}
	return r
}
func (p *peerClient) status(s PeerStatus) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s.Updated = time.Now()
	p.statuses[s.Rule] = s
}
func (m *ClientManager) localServices(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		httpx.Reply(w, 200, m.peerReport())
		return
	}
	p := m.peering
	p.mu.Lock()
	defer func() { p.mu.Unlock(); m.ingresses.ReconcileAuthorizations() }()
	next := append([]TCPService{}, p.services...)
	createdID := ""
	if r.Method == "POST" {
		var s TCPService
		if err := httpx.Decode(w, r, &s); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		s.ID = security.RandomID()
		createdID = s.ID
		if s.Kind == "private-http" {
			s.Target = model.PrivateHTTPTarget(s.ID)
		}
		if !m.serviceEnabled(s) {
			httpx.Error(w, 403, errors.New("本节点未启用此能力"))
			return
		}
		if err := validateTCPService(s); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if len(next) >= 64 {
			httpx.Error(w, 409, errors.New("最多 64 个共享服务"))
			return
		}
		next = append(next, s)
	} else {
		found := false
		for i, s := range next {
			if s.ID == r.PathValue("id") {
				next = append(next[:i], next[i+1:]...)
				found = true
				break
			}
		}
		if !found {
			httpx.Error(w, 404, errors.New("服务不存在"))
			return
		}
	}
	if err := storage.WriteJSON(p.file, next); err != nil {
		httpx.Error(w, 500, errors.New("保存服务声明失败"))
		return
	}
	p.services = next
	if r.Method == "DELETE" {
		delete(p.budgets, r.PathValue("id"))
		delete(p.httpSequences, r.PathValue("id"))
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
	httpx.Reply(w, 200, map[string]any{"ok": true, "id": createdID, "services": next})
}

type peerWorker struct {
	rule      PeerRule
	signature string
	cancel    context.CancelFunc
	done      chan struct{}
	lease     authorization.Lease
}

func (m *ClientManager) maintainPeers(ctx context.Context, state clientIdentity, client *http.Client, headers http.Header) {
	clientOrigin, clientPin := state.GatewayURL, state.Pin
	defer func() { client.CloseIdleConnections() }()
	m.peering.mu.Lock()
	m.peering.leaseMode = state.ActiveActive
	m.peering.mu.Unlock()
	workers := map[string]*peerWorker{}
	var cached peerAssignments
	var cachedLease authorization.Lease
	defer func() {
		for _, w := range workers {
			w.cancel()
		}
		for _, w := range workers {
			<-w.done
		}
		m.peering.mu.Lock()
		m.peering.statuses = map[string]PeerStatus{}
		m.peering.rules = map[string]PeerRule{}
		m.peering.leases = map[string]*authorization.Lease{}
		m.peering.addressFences = nil
		m.peering.mu.Unlock()
	}()
	for ctx.Err() == nil {
		if state.ActiveActive {
			m.mu.RLock()
			generation := m.generation
			m.mu.RUnlock()
			state = m.selectCoordinator(ctx, state, generation)
			if state.GatewayURL != clientOrigin || state.Pin != clientPin {
				if next, err := security.PinnedClient(state.GatewayURL, state.Pin); err == nil {
					client.CloseIdleConnections()
					client = next
					clientOrigin, clientPin = state.GatewayURL, state.Pin
				}
			}
		}
		report := m.peerReport()
		body, _ := json.Marshal(report)
		requestCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		req, _ := http.NewRequestWithContext(requestCtx, "POST", state.GatewayURL+"/node-api/peer-config", strings.NewReader(string(body)))
		req.Header = headers.Clone()
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		var assignments peerAssignments
		revoked := false
		if err == nil {
			if resp.StatusCode != 200 {
				err = errors.New("peer configuration rejected")
				revoked = resp.StatusCode == 401 || resp.StatusCode == 403
			} else {
				err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&assignments)
			}
			resp.Body.Close()
		}
		cancel()
		fresh := false
		if state.ActiveActive {
			client.CloseIdleConnections()
			if err == nil {
				err = cachedLease.Confirm(assignments.Revision, assignments.IssuedAt, assignments.ValidUntil, time.Now(), 10*time.Minute)
				if err == nil {
					cached = assignments
					fresh = true
					_ = m.onlineLease.Confirm(assignments.Revision, assignments.IssuedAt, assignments.ValidUntil, time.Now(), 10*time.Minute)
				}
			}
			if revoked {
				cachedLease.Revoke()
				m.onlineLease.Revoke()
			}
			if cachedLease.Valid(time.Now()) {
				assignments = cached
				err = nil
			} else {
				err = errors.New("authorization cache expired")
			}
		}
		if err == nil {
			m.acceptResourceView(assignments.Resources, assignments.ValidUntil)
			go m.resumeResourceMigrations(ctx)
		}
		desired := map[string]string{}
		targets := map[string]string{}
		if err == nil {
			for _, rule := range assignments.Rules {
				if m.checkKnownResourceDenial(rule) != nil {
					continue
				}
				if rule.Transit != nil && m.verifyPacketRoute(rule) != nil {
					continue
				}
				if rule.Transit == nil && rule.Consumer == state.NodeID && m.checkLocalBinding(rule) != nil {
					continue
				}
				target := ""
				if packetIntermediate(rule, state.NodeID) {
					target = "route:" + packetRouteKey(rule)
				} else if rule.Provider == state.NodeID {
					for _, s := range report.Services {
						if s.ID == rule.Service && s.Enabled {
							target = s.Target
							if s.Kind == "exit" || s.Kind == "network-exit" || s.Kind == "network" {
								target = "exit:" + s.ID
							}
							if s.Kind == "frame" {
								target = "frame:" + s.ID
							}
						}
					}
					if target == "" {
						continue
					}
				}
				raw, _ := json.Marshal(rule)
				desired[rule.ID] = string(raw) + target
				targets[rule.ID] = target
			}
		}
		m.peering.mu.Lock()
		m.peering.rules = map[string]PeerRule{}
		if err == nil {
			for _, rule := range assignments.Rules {
				m.peering.rules[rule.ID] = rule
			}
		}
		m.peering.mu.Unlock()
		m.ingresses.ReconcileAuthorizations()
		for id, w := range workers {
			ended := false
			select {
			case <-w.done:
				ended = true
			default:
			}
			if desired[id] != w.signature || ended {
				w.cancel()
				<-w.done
				delete(workers, id)
				m.peering.mu.Lock()
				delete(m.peering.statuses, id)
				delete(m.peering.leases, id)
				m.peering.mu.Unlock()
			} else if fresh {
				_ = w.lease.Confirm(assignments.Revision, assignments.IssuedAt, assignments.ValidUntil, time.Now(), 10*time.Minute)
			}
		}
		if err == nil {
			for _, rule := range assignments.Rules {
				signature, ok := desired[rule.ID]
				if !ok || workers[rule.ID] != nil {
					continue
				}
				child, stop := context.WithCancel(ctx)
				worker := &peerWorker{rule: rule, signature: signature, cancel: stop, done: make(chan struct{})}
				if state.ActiveActive {
					if err := worker.lease.Confirm(assignments.Revision, assignments.IssuedAt, assignments.ValidUntil, time.Now(), 10*time.Minute); err != nil {
						stop()
						continue
					}
					m.peering.mu.Lock()
					m.peering.leases[rule.ID] = &worker.lease
					m.peering.mu.Unlock()
					go m.watchPeerLease(child, worker, rule.ID)
				}
				workers[rule.ID] = worker
				workerState, workerClient := state, client
				go func(rule PeerRule, target string) {
					defer close(worker.done)
					m.runPeer(child, workerState, workerClient, headers, rule, target)
				}(rule, targets[rule.ID])
			}
		}
		m.refreshAddressFences(ctx, workers)
		select {
		case <-ctx.Done():
			return
		case <-m.peering.wake:
		case <-time.After(5 * time.Second):
		}
	}
}
func (m *ClientManager) runPeer(ctx context.Context, state clientIdentity, client *http.Client, headers http.Header, rule PeerRule, target string) {
	lastError := ""
	var relayUntil time.Time
	var retry pathquality.Backoff
	var rendezvousFailures uint64
	for ctx.Err() == nil {
		if state.ActiveActive {
			state = m.selectPeerCoordinator(ctx, state, rule.ID, rendezvousFailures)
			if next, err := security.PinnedClient(state.GatewayURL, state.Pin); err == nil {
				client = next
			}
		}
		m.peering.status(PeerStatus{Execution: rule.Execution, Name: rule.Name, Listen: rule.Listen, Role: peerRole(rule, state.NodeID), Rule: rule.ID, Revision: rule.Revision, State: "connecting", Error: lastError})
		attempt := withRouteHealth(tracePeerAttempt(ctx, rule, state), rule)
		tracePeer(attempt, "attempt_started", nil)
		err := m.servePeer(attempt, state, client, headers, rule, target, time.Now().Before(relayUntil))
		tracePeer(attempt, "attempt_ended", err, "context_canceled", ctx.Err() != nil)
		var negotiation *peerRendezvousError
		if errors.As(err, &negotiation) {
			rendezvousFailures++
		} else {
			rendezvousFailures = 0
		}
		if routeHealth(attempt).Snapshot(time.Now(), pathquality.Config{}.Normalized()).Ready {
			retry.Reset()
		}
		if state.ActiveActive {
			client.CloseIdleConnections()
		}
		if ctx.Err() != nil {
			return
		}
		var failed *peerPathFailure
		if errors.As(err, &failed) && (rule.Mode == "auto" || rule.Mode == "") {
			relayUntil = time.Now().Add(pathRecoveryDelay)
		}
		message := "连接中断，正在重新协商"
		if err != nil {
			message = err.Error()
			if len(message) > 280 {
				message = strings.ToValidUTF8(message[:280], "�")
			}
		}
		lastError = message
		m.peering.status(PeerStatus{Execution: rule.Execution, Name: rule.Name, Listen: rule.Listen, Role: peerRole(rule, state.NodeID), Rule: rule.ID, Revision: rule.Revision, State: "retrying", Error: message})
		delay := 3 * time.Second
		if rule.Protocol == "route" {
			delay = retry.Failure()
		}
		tracePeer(attempt, "retry_scheduled", nil, "delay_ms", delay.Milliseconds())
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

type wsDatagrams struct {
	fail     context.CancelFunc
	ctx      context.Context
	conn     *websocket.Conn
	sent     atomic.Uint64
	received atomic.Uint64
}

func (c *wsDatagrams) Read(b []byte) (int, error) {
	kind, data, err := c.conn.Read(c.ctx)
	if err != nil {
		if c.fail != nil {
			c.fail()
		}
		return 0, err
	}
	if kind != websocket.MessageBinary || len(data) > len(b) {
		return 0, errors.New("invalid relay datagram")
	}
	c.received.Add(uint64(len(data)))
	return copy(b, data), nil
}
func (c *wsDatagrams) Write(b []byte) (int, error) {
	if err := c.conn.Write(c.ctx, websocket.MessageBinary, b); err != nil {
		if c.fail != nil {
			c.fail()
		}
		return 0, err
	}
	c.sent.Add(uint64(len(b)))
	return len(b), nil
}
func (c *wsDatagrams) Close() error { return c.conn.CloseNow() }

func (m *ClientManager) servePeer(parent context.Context, state clientIdentity, client *http.Client, headers http.Header, rule PeerRule, target string, preferRelay bool) (result error) {
	if rule.Targets != nil {
		var stop context.CancelFunc
		parent, stop = context.WithDeadline(parent, rule.Targets.ExpiresAt)
		defer stop()
	}
	if rule.Sources != nil {
		var cancelSource context.CancelFunc
		parent, cancelSource = context.WithDeadline(parent, rule.Sources.ExpiresAt)
		defer cancelSource()
	}
	parent = withRouteHealth(parent, rule)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	headers = headers.Clone()
	if state.localRendezvous {
		headers.Set(localRendezvousHeader, "local")
	}
	ws, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(state.GatewayURL, "https")+"/node-api/peer/"+url.PathEscape(rule.ID)+"?revision="+url.QueryEscape(rule.Revision), &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers})
	if err != nil {
		tracePeer(parent, "signaling_dial_failed", err)
		return &peerRendezvousError{cause: err}
	}
	defer ws.CloseNow()
	ws.SetReadLimit(128 << 10)
	setup, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	var hello struct {
		Config   connectivity.ICEConfig `json:"config"`
		Provider bool                   `json:"provider"`
		Network  string                 `json:"network,omitempty"`
	}
	if err := wsjson.Read(setup, ws, &hello); err != nil {
		tracePeer(parent, "greeting_failed", err)
		return &peerRendezvousError{cause: err}
	}
	tracePeer(parent, "greeting_received", nil)
	provider := state.NodeID == rule.Provider
	if hello.Provider != provider {
		return errors.New("对端角色无效")
	}
	key, err := connectivity.NewKey()
	if err != nil {
		return err
	}
	if err := validateExecution(rule); err != nil {
		return err
	}
	description := connectivity.Description{PublicKey: key.Public()}
	var sshKey *connectivity.SSHKey
	var quicKey *connectivity.QUICKey
	if peerProfile(rule) == connectivity.NativeQUICProfile || peerProfile(rule) == connectivity.FrameQUICProfile {
		quicKey, err = connectivity.NewQUICKey()
		if err != nil {
			return err
		}
	}
	ipsecProfile := peerProfile(rule) == connectivity.NativeIPsecProfile
	streamOnly := connectivity.RequiresStreamPath(peerProfile(rule))
	if streamOnly && hello.Config.Mode != "" && hello.Config.Mode != "auto" && hello.Config.Mode != "https" {
		return errors.New("selected protocol requires a stream path")
	}
	if peerProfile(rule) == connectivity.SSHProfile {
		if hello.Config.Mode != "" && hello.Config.Mode != "auto" && hello.Config.Mode != "https" {
			return errors.New("SSH requires a stream path")
		}
		sshKey, err = connectivity.NewSSHKey()
		if err != nil {
			return err
		}
		description.ProtocolKey = sshKey.Public()
	}

	var agent *ice.Agent
	var ic *ice.Conn
	preferRelay = preferRelay && (hello.Config.Mode == "auto" || hello.Config.Mode == "")
	if !streamOnly && hello.Config.Mode != "https" && !preferRelay {
		agent, err = connectivity.NewICE(hello.Config)
		if err == nil {
			defer agent.Close()
			gather, done := context.WithTimeout(setup, 10*time.Second)
			d, e := connectivity.Gather(gather, agent, key.Public())
			if e != nil {
				// A slow/unreachable TURN transport must not discard usable
				// host, reflexive or relay candidates already gathered.
				if candidates, err := agent.GetLocalCandidates(); err == nil {
					for _, candidate := range candidates {
						d.Candidates = append(d.Candidates, candidate.Marshal())
					}
				}
			}
			description = d
			done()
		}
	}
	if quicKey != nil {
		description.ProtocolKey = quicKey.Public()
	}
	description.PathHealth = true
	description.BulkPathHealth = true
	description.ExecutionPlan = executionDigest(hello.Network, rule)
	if wsjson.Write(setup, ws, description) != nil {
		return errors.New("发送候选失败")
	}
	var remote connectivity.Description
	if wsjson.Read(setup, ws, &remote) != nil {
		return errors.New("获取对端候选失败")
	}
	if description.ExecutionPlan != "" && remote.ExecutionPlan != description.ExecutionPlan {
		return errors.New("peer execution capability mismatch")
	}
	if agent != nil && len(description.Candidates) > 0 && connectivity.AddRemote(agent, remote) == nil {
		connect, done := context.WithTimeout(setup, 20*time.Second)
		if provider {
			ic, err = agent.Accept(connect, remote.Ufrag, remote.Password)
		} else {
			ic, err = agent.Dial(connect, remote.Ufrag, remote.Password)
		}
		done()
	}
	if wsjson.Write(setup, ws, map[string]bool{"ready": ic != nil && err == nil}) != nil {
		return errors.New("路径协商中断")
	}
	var decision struct {
		ICE bool `json:"ice"`
	}
	if wsjson.Read(setup, ws, &decision) != nil {
		return errors.New("指定路径不可用，等待重新协商")
	}
	defer func() {
		// Expired/revoked grants and deliberate shutdown are not path failures.
		var localFailure *peerLocalFailure
		if decision.ICE && result != nil && parent.Err() == nil && !errors.As(result, &localFailure) {
			result = &peerPathFailure{result}
		}
	}()
	if sshKey != nil {
		if decision.ICE {
			return errors.New("SSH datagram path is unsupported")
		}
		stop()
		return m.servePeerSSH(ctx, rule, provider, peerStreamConn(ctx, ws), sshKey, remote.ProtocolKey, key.Public()[:16])
	}
	if peerProfile(rule) == connectivity.ShadowsocksProfile {
		if decision.ICE {
			return errors.New("Shadowsocks stream profile cannot use a datagram path")
		}
		secret, e := connectivity.ShadowsocksSecret(key, remote.PublicKey, description.ExecutionPlan)
		if e != nil {
			return e
		}
		stop()
		return m.servePeerShadowsocks(ctx, rule, provider, peerStreamConn(ctx, ws), secret, key.Public()[:16])
	}
	var datagrams io.ReadWriteCloser
	relay := &wsDatagrams{ctx: ctx, conn: ws, fail: cancel}
	since := time.Now()
	if decision.ICE {
		if ic == nil {
			return errors.New("ICE 状态不一致")
		}
		datagrams = ic
		_ = agent.OnConnectionStateChange(func(s ice.ConnectionState) {
			if s == ice.ConnectionStateFailed {
				cancel()
			}
		})
		readCtx := ws.CloseRead(ctx)
		go func() {
			select {
			case <-readCtx.Done():
				if !state.ActiveActive {
					cancel()
				}
			case <-ctx.Done():
			}
		}()
		go func() {
			ticker := time.NewTicker(20 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					ping, done := context.WithTimeout(ctx, 30*time.Second)
					err := ws.Ping(ping)
					done()
					if err != nil {
						if !state.ActiveActive {
							cancel()
						}
						return
					}
				}
			}
		}()
	} else {
		datagrams = relay
		if agent != nil {
			_ = agent.Close()
		}
	}
	observe := func() *connectivity.Path {
		if decision.ICE {
			p := connectivity.Observe(agent, ic, key.Public()[:16], since)
			if quicKey != nil {
				p.Security = "QUIC/TLS1.3"
			}
			if ipsecProfile {
				p.Security = "IPsec/IKEv2"
			}
			return &p
		}
		security := "WireGuard"
		if quicKey != nil {
			security = "QUIC/TLS1.3"
		}
		if ipsecProfile {
			security = "IPsec/IKEv2"
		}
		return &connectivity.Path{ID: key.Public()[:16], Carrier: "HTTPS", Security: security, Kind: "gateway-relay", ConnectedAt: since, BytesSent: relay.sent.Load(), BytesReceived: relay.received.Load()}
	}
	if quicKey != nil {
		if peerProfile(rule) == connectivity.FrameQUICProfile {
			return m.serveFrameQUIC(ctx, setup, stop, rule, provider, datagrams, quicKey, remote.ProtocolKey, observe)
		}
		return m.serveNativeQUIC(ctx, setup, stop, rule, provider, datagrams, quicKey, remote.ProtocolKey, observe)
	}
	if ipsecProfile {
		return m.serveNativeIPsec(ctx, setup, stop, rule, provider, datagrams, key, remote.PublicKey, description.ExecutionPlan, observe)
	}
	if peerProfile(rule) == connectivity.NativeWireGuardProfile {
		return m.serveNativeWireGuard(ctx, setup, stop, rule, provider, datagrams, key, remote.PublicKey, observe)
	}
	tunnel, err := connectivity.NewWireGuard(datagrams, key, remote.PublicKey, provider)
	if err != nil {
		return errors.New("对端 WireGuard 密钥验证失败")
	}
	defer tunnel.Close()
	stopTunnel := context.AfterFunc(ctx, func() { _ = tunnel.Close() })
	defer stopTunnel()
	var active atomic.Int64
	var rtt atomic.Int64
	var errorMu sync.Mutex
	var dialError string
	pathNote := ""
	if !decision.ICE && hello.Config.Mode != "https" {
		pathNote = "ICE/TURN 协商未成功，当前使用 HTTPS 兜底"
		if preferRelay {
			pathNote = "路径恢复观察期，当前使用 HTTPS 中继"
		}
	}
	publish := func() {
		errorMu.Lock()
		lastError := dialError
		errorMu.Unlock()
		if lastError == "" {
			lastError = pathNote
		}
		phase := "ready"
		if rule.Protocol == "route" {
			nativeReady := m.meshAttached(rule)
			if !nativeReady {
				phase = "connecting"
				if lastError == "" {
					lastError = "等待原生网络接口"
				}
			}
		}
		m.peering.status(PeerStatus{Execution: rule.Execution, Negotiated: rule.Execution != nil, Name: rule.Name, Listen: rule.Listen, Role: peerRole(rule, state.NodeID), Rule: rule.ID, Revision: rule.Revision, State: phase, Error: lastError, Path: observe(), RTT: float64(rtt.Load()) / 1e6, Active: active.Load()})
	}
	probeAddress := netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort+1)
	localProbeAddress := probeAddress
	if provider {
		probeAddress = netip.AddrPortFrom(connectivity.NodeIP, connectivity.TunnelPort+1)
	} else {
		localProbeAddress = netip.AddrPortFrom(connectivity.NodeIP, connectivity.TunnelPort+1)
	}
	if provider || remote.PathHealth {
		probeListener, e := tunnel.Net.ListenTCPAddrPort(localProbeAddress)
		if e != nil {
			return e
		}
		defer probeListener.Close()
		go servePeerProbes(probeListener)
	}
	probeSize := 16
	if remote.BulkPathHealth {
		probeSize = peerBulkProbeSize
		probeAddress = netip.AddrPortFrom(probeAddress.Addr(), connectivity.TunnelPort+2)
		localBulk := netip.AddrPortFrom(localProbeAddress.Addr(), connectivity.TunnelPort+2)
		bulkListener, e := tunnel.Net.ListenTCPAddrPort(localBulk)
		if e != nil {
			return e
		}
		defer bulkListener.Close()
		go servePeerProbesSized(bulkListener, peerBulkProbeSize)
	}
	probePath := func(probeCtx context.Context) (time.Duration, error) {
		return peerProbeSized(probeCtx, func(c context.Context) (net.Conn, error) { return tunnel.Net.DialContextTCPAddrPort(c, probeAddress) }, 8*time.Second, probeSize)
	}
	var localAccess *access.Session
	if !provider && rule.Access != nil && rule.Protocol != "route" {
		localAccess = m.newAccessSession(rule, tunnel)
	}
	var listener net.Listener
	if provider {
		listener, err = tunnel.Net.ListenTCPAddrPort(netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
	} else {
		duration, e := probePath(setup)
		recordRouteProbe(ctx, duration, e)
		if e != nil {
			slog.Warn("peer encrypted path check failed", "rule", rule.ID, "provider", provider, "ice", decision.ICE, "bytes", probeSize, "path", observe(), "error", e)
			return fmt.Errorf("加密路径验证失败: %w", e)
		}
		rtt.Store(duration.Nanoseconds())
		if rule.Protocol == "route" {
			listener = &nativeListener{ctx: ctx, stop: make(chan struct{}), dial: func(c context.Context) (net.Conn, error) {
				return tunnel.Net.DialContextTCPAddrPort(c, netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
			}}
		} else if localAccess != nil {
			listener, err = localAccess.Listen()
		} else {
			listener, err = net.Listen("tcp", rule.Listen)
		}
	}
	if err != nil {
		return errors.New("本地入口端口无法监听，请检查端口占用")
	}
	defer listener.Close()
	closeListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer closeListener()
	if localAccess != nil && localAccess.Spec.Mode == "dns" {
		udp, e := localAccess.ListenDNSPacket()
		if e != nil {
			return errors.New("DNS UDP 入口无法监听")
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = localAccess.ServeDNSUDP(ctx, udp); cancel() }()
		defer func() { cancel(); udp.Close(); <-done }()
	}
	stop()
	// Capability negotiated by both authenticated descriptions. Old providers
	// already expose the echo endpoint; old consumers do not.
	if !provider || remote.PathHealth {
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					duration, e := probePath(ctx)
					recordRouteProbe(ctx, duration, e)
					if e != nil {
						if ctx.Err() == nil {
							slog.Warn("peer encrypted path check failed", "rule", rule.ID, "provider", provider, "ice", decision.ICE, "bytes", probeSize, "path", observe(), "error", e)
							errorMu.Lock()
							dialError = "加密数据路径无响应，正在重新协商"
							errorMu.Unlock()
						}
						cancel()
						return
					}
					rtt.Store(duration.Nanoseconds())
				}
			}
		}()
	}
	publish()
	// Periodic observations contain counters only; never ICE/TURN secrets.
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				publish()

			}
		}
	}()
	slots := make(chan struct{}, 32)
	var streams sync.WaitGroup
	defer func() { cancel(); _ = tunnel.Close(); streams.Wait() }()
	for {
		incoming, err := listener.Accept()
		if err != nil {
			if rule.Protocol == "route" {
				errorMu.Lock()
				message := dialError
				errorMu.Unlock()
				if message != "" {
					return errors.New(message)
				}
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			incoming.Close()
			continue
		}
		streams.Add(1)
		go func() {
			defer streams.Done()
			defer func() { <-slots }()
			defer incoming.Close()
			if rule.Protocol == "route" {
				active.Add(1)
				defer active.Add(-1)
				if e := m.serveNative(ctx, incoming, rule, provider); e != nil {
					errorMu.Lock()
					dialError = e.Error()
					errorMu.Unlock()
				}
				cancel()
				return
			}
			if localAccess != nil {
				active.Add(1)
				defer active.Add(-1)
				localAccess.Handle(ctx, incoming)
				return
			}
			dial, done := context.WithTimeout(ctx, 8*time.Second)
			var outgoing net.Conn
			var err error
			if rule.Protocol == "udp-fixed" && provider {
				done()
				active.Add(1)
				defer active.Add(-1)
				m.serveDatagramPort(ctx, incoming, rule, target)
				return
			}
			if rule.Protocol == "ip" && provider {
				active.Add(1)
				defer active.Add(-1)
				done()
				m.servePacketExit(ctx, incoming, rule)
				return
			}
			if rule.Protocol == "http" || rule.Protocol == "socks5" || rule.Protocol == "udp" {
				done()
				active.Add(1)
				defer active.Add(-1)
				if provider {
					m.serveExit(ctx, incoming, rule)
				} else {
					dialExit := func(c context.Context, address string) (net.Conn, error) {
						c, stop := context.WithTimeout(c, 12*time.Second)
						defer stop()
						out, err := tunnel.Net.DialContextTCPAddrPort(c, netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
						if err != nil {
							return nil, err
						}
						return egress.Request(c, out, address)
					}
					access.ServeProxy(ctx, incoming, rule.Protocol, dialExit)
				}
				return
			}
			if provider {
				if m.checkFixedService(rule, target) != nil {
					done()
					cancel()
					return
				}
				if rule.ResourceGrant != nil {
					release, denied := m.resourceBudget(rule).Acquire(model.Stream)
					if denied != nil {
						done()
						return
					}
					defer release()
				}
				outgoing, err = m.dialFixedTarget(ctx, dial, rule, target)
				if err == nil {
					if err = m.checkFixedService(rule, target); err != nil {
						outgoing.Close()
					}
				}
			} else {
				outgoing, err = tunnel.Net.DialContextTCPAddrPort(dial, netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
			}
			done()
			errorMu.Lock()
			if err != nil {
				if provider {
					dialError = "目标服务连接失败，请检查提供方服务地址与运行状态"
				} else {
					dialError = "对端 TCP 通道暂不可用"
				}
			} else {
				dialError = ""
			}
			errorMu.Unlock()
			if err != nil {
				return
			}
			if !provider && rule.ResourceGrant != nil {
				outgoing = stream.Guard(ctx, outgoing, func() error { return m.checkConsumerGrant(rule) }, nil)
			}
			if provider {
				outgoing = stream.Guard(ctx, outgoing, func() error { return m.checkFixedService(rule, target) }, nil)
			}
			defer outgoing.Close()
			active.Add(1)
			defer active.Add(-1)
			stream.Bridge(ctx, incoming, outgoing)
		}()
	}
}
