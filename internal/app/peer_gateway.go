package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

type peerGateway struct {
	mu      sync.Mutex
	catalog map[string]peerReport
	seen    map[string]time.Time
	pairs   map[string]*peerPair
	local   map[string]time.Time
}
type peerPair struct {
	traceID string
	bytes   atomic.Uint64
	slots   map[string]*websocket.Conn
	ready   chan struct{}
	done    chan struct{}
	once    sync.Once
	rule    PeerRule
}

func newPeerGateway() *peerGateway {
	return &peerGateway{catalog: map[string]peerReport{}, seen: map[string]time.Time{}, pairs: map[string]*peerPair{}, local: map[string]time.Time{}}
}
func (p *peerPair) close() { p.once.Do(func() { close(p.done) }) }
func (g *Gateway) closePeerNode(id string) {
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	delete(g.peering.catalog, id)
	delete(g.peering.seen, id)
	delete(g.peering.local, id)
	for _, p := range g.peering.pairs {
		if p.rule.Provider == id || p.rule.Consumer == id {
			p.close()
		}
	}
}
func (g *Gateway) closePeerRule(id string) {
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	if p := g.peering.pairs[id]; p != nil {
		p.close()
	}
}
func (g *Gateway) peerRule(id string) (PeerRule, bool) {
	for _, p := range g.runtimePeerRules() {
		if p.ID == id {
			return p, true
		}
	}
	return PeerRule{}, false
}
func (g *Gateway) exported(p PeerRule) bool {
	return g.peerExportReason(p) == ""
}

// Empty means the live service declaration is usable. These reasons are for
// local diagnostics only; they neither grant access nor expose policy to callers.
func (g *Gateway) peerExportReason(p PeerRule) string {
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	if time.Since(g.peering.seen[p.Provider]) > 20*time.Second {
		return "provider_report_stale"
	}
	if g.plane != nil && g.plane.active && time.Since(g.peering.local[p.Provider]) >= 20*time.Second && len(g.plane.nodeSources(p.Provider)) == 0 {
		return "provider_presence_unavailable"
	}
	if p.Transit != nil {
		root, path, e := packetRouteRoot(p)
		if e != nil {
			return "transit_route_invalid"
		}
		for _, node := range path {
			if time.Since(g.peering.seen[node]) > 20*time.Second || !packetTransitOffered(g.peering.catalog[node], p, node) {
				return "transit_report_unavailable"
			}
		}
		for _, s := range g.peering.catalog[root.Provider].Services {
			if s.ID == root.Service && s.Enabled && model.Digest(s.Network) == model.Digest(root.ServicePolicy.Network) {
				return ""
			}
		}
		return "transit_root_service_unavailable"
	}
	for _, s := range g.peering.catalog[p.Provider].Services {
		if _, err := serviceExecution(s, p); s.ID == p.Service && err == nil {
			if p.Access != nil {
				if hasFeature(g.peering.catalog[p.Provider], accessFeature) && hasFeature(g.peering.catalog[p.Consumer], accessFeature) {
					return ""
				}
				return "access_capability_unavailable"
			}
			if s.Kind == "network-exit" && (!hasFeature(g.peering.catalog[p.Provider], "network-exit-v1") || !hasFeature(g.peering.catalog[p.Consumer], "network-exit-v1")) {
				return "network_exit_capability_unavailable"
			}
			if s.Kind == "exit" && (!hasFeature(g.peering.catalog[p.Provider], "application-exit-v1") || !hasFeature(g.peering.catalog[p.Consumer], "application-exit-v1")) {
				return "application_exit_capability_unavailable"
			}
			return ""
		}
	}
	return "service_declaration_unavailable"
}
func (g *Gateway) peerState(w http.ResponseWriter, r *http.Request) {
	g.peering.mu.Lock()
	relayBytes := map[string]uint64{}
	for id, p := range g.peering.pairs {
		relayBytes[id] = p.bytes.Load()
	}
	catalog := map[string]peerReport{}
	for id, report := range g.peering.catalog {
		if time.Since(g.peering.seen[id]) < 20*time.Second {
			catalog[id] = report
		}
	}
	g.peering.mu.Unlock()
	rules := g.runtimePeerRules()
	if rules == nil {
		rules = []PeerRule{}
	}
	network := ""
	if g.plane != nil {
		network = g.plane.config.Network
	}
	projections := []resourceProjection{}
	for _, p := range rules {
		for _, service := range catalog[p.Provider].Services {
			if service.ID == p.Service {
				if v, err := projectPeer(network, p, service); err == nil {
					projections = append(projections, v)
				}
			}
		}
	}
	httpx.Reply(w, 200, map[string]any{"rules": rules, "catalog": catalog, "relay_bytes": relayBytes, "resource_projection": projections, "projection_only": true})
}
func (g *Gateway) savePeerRule(w http.ResponseWriter, r *http.Request) {
	var p PeerRule
	if err := httpx.Decode(w, r, &p); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if r.Method == "POST" {
		p.ID = security.RandomID()
	} else {
		p.ID = r.PathValue("id")
	}
	if err := normalizePeerAccess(&p); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if p.Access != nil && !g.config.ResourceContracts {
		httpx.Error(w, 409, errors.New("access bindings require resource_contracts"))
		return
	}
	p.Revision = security.RandomID()
	p.ResourceGrant = nil
	p.Binding = nil
	p.ServicePolicy = nil
	p.Execution = nil
	// Serialize with enrollment, revocation and signaling admission.
	g.enrollMu.Lock()
	defer g.enrollMu.Unlock()
	if err := validatePeerRule(p, g.store.snapshot().Nodes); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if p.Enabled && !g.exported(p) {
		httpx.Error(w, 409, errors.New("提供方尚未声明此服务，或节点不在线"))
		return
	}
	if p.Enabled || p.Access != nil {
		if err := g.bindExecution(&p); err != nil {
			httpx.Error(w, 409, err)
			return
		}
	}
	if p.Mode != "auto" && p.Mode != "https" && !g.config.Connectivity.Enabled {
		httpx.Error(w, 409, errors.New("入口尚未启用 ICE/TURN"))
		return
	}
	err := g.store.update(func(d *DiskState) error {
		if len(d.PeerRules) >= 16 && r.Method == "POST" {
			return errors.New("第一版最多 16 条互访授权")
		}
		found := false
		for i, v := range d.PeerRules {
			if v.ID == p.ID {
				if v.Access != nil && p.Access == nil {
					return errors.New("此规则需要显式 access 配置，不能由旧格式覆盖")
				}
				if !g.config.ResourceContracts && (v.ServicePolicy != nil || v.Execution != nil || v.Access != nil) {
					return errors.New("此授权需要启用 resource_contracts 后修改")
				}
				d.PeerRules[i] = p
				found = true
			} else if p.Enabled && v.Enabled && v.Consumer == p.Consumer && v.Listen == p.Listen {
				return errors.New("访问方本地端口已被其他授权占用")
			}
		}
		if r.Method == "POST" {
			d.PeerRules = append(d.PeerRules, p)
		} else if !found {
			return errors.New("授权不存在")
		}
		audit(d, "peer.save", p.Name)
		return nil
	})
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	g.closePeerRule(p.ID)
	httpx.Reply(w, 200, p)
}
func (g *Gateway) deletePeerRule(w http.ResponseWriter, r *http.Request) {
	g.enrollMu.Lock()
	defer g.enrollMu.Unlock()
	id := r.PathValue("id")
	err := g.store.update(func(d *DiskState) error {
		for i, p := range d.PeerRules {
			if p.ID == id {
				d.PeerRules = append(d.PeerRules[:i], d.PeerRules[i+1:]...)
				audit(d, "peer.delete", p.Name)
				return nil
			}
		}
		return errors.New("授权不存在")
	})
	if err != nil {
		httpx.Error(w, 404, err)
		return
	}
	g.closePeerRule(id)
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (g *Gateway) peerConfig(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("节点身份无效"))
		return
	}
	var report peerReport
	if err := httpx.Decode(w, r, &report); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if len(report.AddressFences) > 256 || len(report.Bindings) > 16 || len(report.Services) > 64 || len(report.Statuses) > 4096 || len(report.Features) > 8 || len(report.ExecutionCapabilities) > 32 {
		httpx.Error(w, 400, errors.New("节点声明数量超限"))
		return
	}
	if report.PacketRouting != nil {
		if report.PacketRouting.Version != 1 || len(report.PacketRouting.Domains) > 16 {
			httpx.Error(w, 400, errors.New("invalid packet routing report"))
			return
		}
		seen := map[packetRoutingDomain]bool{}
		for _, d := range report.PacketRouting.Domains {
			if !namePattern.MatchString(d.Network) || !namePattern.MatchString(d.Domain) || seen[d] {
				httpx.Error(w, 400, errors.New("invalid transit domain"))
				return
			}
			seen[d] = true
		}
	}
	for _, f := range report.Features {
		if len(f) > 64 {
			httpx.Error(w, 400, errors.New("能力声明无效"))
			return
		}
	}
	bindingIDs := map[string]bool{}
	for _, b := range report.Bindings {
		if b.Consumer != node.ID || validBindingShape(b) != nil || bindingIDs[b.Ref.ID] {
			httpx.Error(w, 400, errors.New("invalid binding report"))
			return
		}
		bindingIDs[b.Ref.ID] = true
	}
	ids := map[string]bool{}
	for _, s := range report.Services {
		if validateTCPService(s) != nil || s.ID == "" || ids[s.ID] {
			httpx.Error(w, 400, errors.New("共享服务声明无效"))
			return
		}
		ids[s.ID] = true
	}
	assignments, status, err := g.acceptPeerReport(r, node, report)
	if err != nil {
		httpx.Error(w, status, err)
		return
	}
	httpx.Reply(w, 200, assignments)
}

// Capture the authorization and report under the enrollment lock; never hold
// that lock while a remote caller reads an HTTP response.
func (g *Gateway) acceptPeerReport(r *http.Request, node EnrolledNode, report peerReport) (peerAssignments, int, error) {
	g.enrollMu.Lock()
	defer g.enrollMu.Unlock()
	if _, valid := g.enrolledIdentity(r); !valid {
		return peerAssignments{}, 401, errors.New("节点身份已变更")
	}
	rules := g.runtimePeerRules()
	allowed := map[string]string{}
	authorized := map[string]PeerRule{}
	for _, p := range rules {
		if p.Provider == node.ID || p.Consumer == node.ID {
			allowed[p.ID] = p.Revision
			authorized[p.ID] = p
		}
	}
	filtered := []PeerStatus{}
	for _, ack := range report.AddressFences {
		if !validResourceRef(ack.Allocation) || !validDigest(ack.Challenge) || ack.Identity != addressIdentity(node) {
			return peerAssignments{}, 400, errors.New("invalid address fence report")
		}
	}
	for _, s := range report.Statuses {
		if allowed[s.Rule] != s.Revision || s.Revision == "" {
			continue
		}
		if len(s.Error) > 300 || len(s.State) > 40 || len(s.Name) > 100 || len(s.Listen) > 100 || len(s.Role) > 16 {
			return peerAssignments{}, 400, errors.New("互访状态无效")
		}
		s.Execution = authorized[s.Rule].Execution
		s.Negotiated = s.Negotiated && s.State == "ready" && s.Execution != nil
		s.Updated = time.Now()
		filtered = append(filtered, s)
	}
	report.Statuses = filtered

	g.peering.mu.Lock()
	g.peering.catalog[node.ID] = report
	g.peering.seen[node.ID] = time.Now()
	g.peering.local[node.ID] = g.peering.seen[node.ID]
	g.peering.mu.Unlock()
	rules = g.runtimePeerRules()
	assignments := peerAssignments{Rules: []PeerRule{}, Resources: resourceViewFor(g.store.snapshot().Resources, node.ID)}
	if assignments.Resources != nil {
		assignments.IssuedAt = time.Now()
		assignments.ValidUntil = time.Now().Add(30 * time.Second)
	}
	active := g.plane != nil && g.plane.active
	if active {
		assignments.Revision = g.store.snapshot().Revision
		assignments.IssuedAt = time.Now()
		assignments.ValidUntil = g.plane.until()
	}
	for _, p := range rules {
		if !p.Enabled {
			continue
		}
		if !active && !g.exported(p) {
			g.closePeerRule(p.ID)
			continue
		}
		if p.Provider == node.ID || p.Consumer == node.ID {
			assignments.Rules = append(assignments.Rules, p)
		}
	}
	return assignments, 200, nil
}
func (g *Gateway) connectPeer(w http.ResponseWriter, r *http.Request) {
	g.enrollMu.Lock()
	node, ok := g.enrolledIdentity(r)
	rule, exists := g.peerRule(r.PathValue("id"))
	reason := ""
	switch {
	case !ok:
		reason = "identity_invalid"
	case !exists:
		reason = "rule_unavailable"
	case !rule.Enabled:
		reason = "rule_disabled"
	case node.ID != rule.Provider && node.ID != rule.Consumer:
		reason = "participant_denied"
	case r.URL.Query().Get("revision") != rule.Revision:
		reason = "revision_mismatch"
	default:
		reason = g.peerExportReason(rule)
	}
	if reason != "" {
		g.enrollMu.Unlock()
		if ok {
			slog.Info("peer admission rejected", "node", node.ID, "rule", rule.ID, "reason", reason)
		}
		httpx.Error(w, 403, errors.New("此节点未获得当前服务授权"))
		return
	}
	if g.plane != nil && g.plane.active && r.Context().Value(forwardedPeerKey{}) == nil && r.Header.Get(localRendezvousHeader) != "local" {
		g.enrollMu.Unlock()
		if g.plane.forwardPeer(w, r, node.ID, rule) {
			return
		}
		g.enrollMu.Lock()
		current, exists := g.peerRule(rule.ID)
		if _, valid := g.enrolledIdentity(r); !valid || !g.plane.cached() || !exists || !current.Enabled || current.Revision != rule.Revision || !g.exported(current) {
			g.enrollMu.Unlock()
			httpx.Error(w, 403, errors.New("authorization expired"))
			return
		}
	}
	g.peering.mu.Lock()
	pair := g.peering.pairs[rule.ID]
	if pair != nil {
		select {
		case <-pair.done:
			pair = nil
		default:
		}
	}
	if pair == nil {
		pair = &peerPair{traceID: security.RandomID(), rule: rule, slots: map[string]*websocket.Conn{}, ready: make(chan struct{}), done: make(chan struct{})}
		g.peering.pairs[rule.ID] = pair
	}
	if _, duplicate := pair.slots[node.ID]; duplicate {
		g.peering.mu.Unlock()
		g.enrollMu.Unlock()
		httpx.Error(w, 409, errors.New("节点已在协商"))
		return
	}
	// Reserve the participant before upgrading, but never flush a remote
	// socket while holding the enrollment/catalog locks. A reservation is
	// not ready until the handshake and a fresh authorization check finish.
	pair.slots[node.ID] = nil
	g.peering.mu.Unlock()
	g.enrollMu.Unlock()
	defer pair.close()
	defer func() {
		g.peering.mu.Lock()
		if g.peering.pairs[rule.ID] == pair {
			delete(g.peering.pairs, rule.ID)
		}
		g.peering.mu.Unlock()
	}()
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(128 << 10)
	g.enrollMu.Lock()
	current, exists := g.peerRule(rule.ID)
	_, valid := g.enrolledIdentity(r)
	valid = valid && exists && current.Enabled && current.Revision == rule.Revision && g.exported(current)
	if g.plane != nil && g.plane.active {
		valid = valid && g.plane.cached()
	}
	g.peering.mu.Lock()
	select {
	case <-pair.done:
		valid = false
	default:
	}
	valid = valid && g.peering.pairs[rule.ID] == pair
	owner := false
	if valid {
		pair.slots[node.ID] = ws
		owner = pair.slots[rule.Provider] != nil && pair.slots[rule.Consumer] != nil
		if owner {
			close(pair.ready)
		}
	}
	g.peering.mu.Unlock()
	g.enrollMu.Unlock()
	if !valid {
		return
	}
	slog.Info("peer rendezvous joined", "pair", pair.traceID, "rule", rule.ID, "node", node.ID, "owner", owner)
	defer func() {
		slog.Info("peer rendezvous left", "pair", pair.traceID, "rule", rule.ID, "node", node.ID, "bytes", pair.bytes.Load())
	}()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		select {
		case <-pair.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case <-pair.ready:
		slog.Info("peer rendezvous ready", "pair", pair.traceID, "rule", rule.ID, "node", node.ID)
	case <-timer.C:
		slog.Warn("peer rendezvous timeout", "pair", pair.traceID, "rule", rule.ID, "node", node.ID)
		return
	case <-ctx.Done():
		return
	}
	if !owner {
		<-ctx.Done()
		return
	}
	g.peering.mu.Lock()
	a, b := pair.slots[rule.Provider], pair.slots[rule.Consumer]
	g.peering.mu.Unlock()
	setup, stop := context.WithTimeout(ctx, 50*time.Second)
	defer stop()
	cfg, err := g.iceSettings(EnrolledNode{ID: rule.ID, PathMode: rule.Mode})
	if err != nil {
		return
	}
	if !g.config.Connectivity.Enabled {
		cfg.Mode = "https"
	}
	type greeting struct {
		Config   connectivity.ICEConfig `json:"config"`
		Provider bool                   `json:"provider"`
		Network  string                 `json:"network,omitempty"`
	}
	networkID := ""
	if g.plane != nil {
		networkID = g.plane.config.Network
	}
	if wsjson.Write(setup, a, greeting{cfg, true, networkID}) != nil || wsjson.Write(setup, b, greeting{cfg, false, networkID}) != nil {
		return
	}
	var ad, bd connectivity.Description
	if wsjson.Read(setup, a, &ad) != nil || wsjson.Read(setup, b, &bd) != nil {
		return
	}
	network := ""
	if g.plane != nil {
		network = g.plane.config.Network
	}
	if validateExecution(rule) != nil {
		return
	}
	if expected := executionDigest(network, rule); expected != "" && (ad.ExecutionPlan != expected || bd.ExecutionPlan != expected) {
		return
	}
	if wsjson.Write(setup, a, bd) != nil || wsjson.Write(setup, b, ad) != nil {
		return
	}
	var ar, br struct {
		Ready bool `json:"ready"`
	}
	if wsjson.Read(setup, a, &ar) != nil || wsjson.Read(setup, b, &br) != nil {
		return
	}
	useICE := ar.Ready && br.Ready
	if !useICE && rule.Mode != "auto" && rule.Mode != "https" {
		return
	}
	decision := map[string]bool{"ice": useICE}
	if wsjson.Write(setup, a, decision) != nil || wsjson.Write(setup, b, decision) != nil {
		return
	}
	stop()
	// Only end-to-end encrypted protocol bytes traverse this relay. On ICE paths these sockets
	// remain as authenticated lifetime channels; no business data uses the gateway.
	done := make(chan struct{})
	go func() { defer close(done); defer cancel(); relayPeer(ctx, a, b, &pair.bytes) }()
	relayPeer(ctx, b, a, &pair.bytes)
	cancel()
	_ = a.CloseNow()
	_ = b.CloseNow()
	<-done
}
func relayPeer(ctx context.Context, from, to *websocket.Conn, counter *atomic.Uint64) {
	for {
		kind, data, err := from.Read(ctx)
		if err != nil {
			return
		}
		if kind != websocket.MessageBinary || len(data) > peerRelayMessageLimit {
			return
		}
		if to.Write(ctx, kind, data) != nil {
			return
		}
		counter.Add(uint64(len(data)))
	}
}
