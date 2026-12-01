package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"path/filepath"
	"strconv"
	"strings"
	"stunturn/internal/observability"
	"sync"
	"time"

	"stunturn/internal/certificates"
	"stunturn/internal/cluster"
	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/node"
	"stunturn/internal/telemetry"
)

type Registration struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
}
type Lease struct {
	Name    string    `json:"name"`
	SeenAt  time.Time `json:"seen_at"`
	Expires time.Time `json:"expires_at"`
}
type Probe struct {
	Healthy   bool      `json:"healthy"`
	Status    int       `json:"status"`
	LatencyMS int64     `json:"latency_ms"`
	CheckedAt time.Time `json:"checked_at"`
}
type NodeView struct {
	AuthorizationIssued time.Time          `json:"authorization_issued,omitempty"`
	AuthorizationUntil  time.Time          `json:"authorization_until,omitempty"`
	ID                  string             `json:"id"`
	Name                string             `json:"name"`
	Address             string             `json:"address"`
	Online              bool               `json:"online"`
	SeenAt              time.Time          `json:"seen_at"`
	Connection          string             `json:"connection"`
	Managed             bool               `json:"managed"`
	PathMode            string             `json:"path_mode,omitempty"`
	Path                *connectivity.Path `json:"path,omitempty"`
	PathError           string             `json:"path_error,omitempty"`
}
type Gateway struct {
	roles             node.Roles
	plane             *nodePlane
	metrics           *telemetry.Monitor
	local             *ClientManager
	cluster           *cluster.Node
	peering           *peerGateway
	config            GatewayConfig
	store             *StateStore
	auth              *consoleAuth
	mu                sync.RWMutex
	leases            map[string]Lease
	probes            map[string]Probe
	sequences         map[string]uint64
	active            map[string]int
	requests          uint64
	client            *http.Client
	probeWake         chan struct{}
	certMu            sync.Mutex
	certBusy          bool
	now               func() time.Time
	enrollMu          sync.Mutex
	enrollLimiter     *consoleAuth
	reverse           map[string]*reverseNode
	reverseTransports map[string]*http.Transport
	paths             map[string]*nodePath
	pathPending       map[string]bool
	pathCooldown      map[string]time.Time
	pathErrors        map[string]string
}

func NewGateway(c GatewayConfig) (*Gateway, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	auth := newConsoleAuth(c)
	if err := auth.loadAccount(c.AccountPath, c.StatePath); err != nil {
		return nil, err
	}
	store, err := openStore(c.StatePath)
	if err != nil {
		return nil, err
	}
	for _, p := range store.snapshot().PeerRules {
		if err := validatePeerRule(p, store.snapshot().Nodes); err != nil {
			return nil, err
		}
	}
	for _, rule := range store.snapshot().Rules {
		if err := validateRule(&rule, policiesFrom(c.Nodes, store.snapshot().Nodes)); err != nil {
			return nil, err
		}
	}
	return &Gateway{metrics: telemetry.New(), peering: newPeerGateway(), config: c, store: store, auth: auth, leases: map[string]Lease{}, probes: map[string]Probe{}, sequences: map[string]uint64{}, active: map[string]int{},
		client: &http.Client{Transport: httpx.Transport(), Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, probeWake: make(chan struct{}, 1), now: time.Now,
		enrollLimiter: newConsoleAuth(c), reverse: map[string]*reverseNode{}, reverseTransports: map[string]*http.Transport{}, paths: map[string]*nodePath{}, pathPending: map[string]bool{}, pathCooldown: map[string]time.Time{}, pathErrors: map[string]string{}}, nil
}

func (g *Gateway) ControlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/register", func(w http.ResponseWriter, r *http.Request) {
		var reg Registration
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&reg); err != nil {
			httpx.Reply(w, 400, map[string]string{"error": "invalid registration"})
			return
		}
		if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			httpx.Reply(w, 400, map[string]string{"error": "invalid registration"})
			return
		}
		node, ok := g.config.Nodes[reg.NodeID]
		if !ok || !bearerOK(r, node.Token) {
			httpx.Reply(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if len(reg.Name) > 100 {
			httpx.Reply(w, 400, map[string]string{"error": "invalid node name"})
			return
		}
		now := g.now()
		g.mu.Lock()
		prior, known := g.leases[reg.NodeID]
		g.leases[reg.NodeID] = Lease{Name: reg.Name, SeenAt: now, Expires: now.Add(time.Duration(g.config.LeaseSeconds) * time.Second)}
		g.mu.Unlock()
		if !known || !now.Before(prior.Expires) {
			slog.Info("node registered", "node_id", reg.NodeID)
			g.wakeProbes()
		}
		httpx.Reply(w, 200, map[string]int{"lease_seconds": g.config.LeaseSeconds})
	})
	mux.HandleFunc("GET /v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		if !bearerOK(r, g.config.AdminToken) {
			httpx.Reply(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		httpx.Reply(w, 200, g.nodes())
	})
	return mux
}

func (g *Gateway) nodes() []NodeView {
	policies := g.nodePolicies()
	modes := map[string]string{}
	for _, n := range g.store.snapshot().Nodes {
		modes[n.ID] = nodeMode(n)
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	result := []NodeView{}
	for id, p := range policies {
		l := g.leases[id]
		name := l.Name
		if name == "" {
			name = p.name
			if name == "" {
				name = id
			}
		}
		connection, address := "WireGuard", p.AgentURL
		online := g.now().Before(l.Expires)
		if p.reverse {
			connection = "HTTPS"
			address = "出站 HTTPS 连接"
			online = online && g.reverse[id] != nil && !g.reverse[id].session.IsClosed()
		}
		var observed *connectivity.Path
		if path := g.paths[id]; path != nil && !path.session.IsClosed() {
			v := path.observe()
			observed = &v
			connection = "WireGuard / ICE"
			if v.Kind == "relay" {
				connection = "WireGuard / TURN " + strings.ToUpper(v.RelayProtocol)
			}
			address = "加密节点路径：" + v.Kind
		} else if p.reverse && modes[id] != "auto" && modes[id] != "https" {
			connection = "等待指定路径"
		}
		if !online && g.plane != nil && g.plane.active && g.plane.cached() && len(g.plane.nodeSources(id)) > 0 {
			online = true
			connection = "经协调节点"
			address = "远端在线会话"
		}
		result = append(result, NodeView{ID: id, Name: name, Address: address, Online: online, SeenAt: l.SeenAt, Connection: connection, Managed: p.reverse, PathMode: modes[id], Path: observed, PathError: g.pathErrors[id]})
	}
	return result
}

func (g *Gateway) PublicHandler() http.Handler {
	return g.ingressHandler(false)
}

const ipPortHeader = "X-Stunturn-IP-Port"

func (g *Gateway) IPHandler() http.Handler {
	return g.ingressHandler(true)
}

func (g *Gateway) ingressHandler(ipEntry bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w, finish := observability.Access(w, r, "public", "")
		defer finish()
		if !g.roleAllowed("gateway") {
			http.NotFound(w, r)
			return
		}
		if g.plane != nil && g.plane.active && !g.plane.cached() {
			httpx.Error(w, 503, errors.New("authorization cache expired"))
			return
		}
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.TrimSuffix(host, ".")
		port := 0
		if ipEntry {
			var err error
			port, err = strconv.Atoi(r.Header.Get(ipPortHeader))
			if err != nil || (port != 443 && !validIPPort(port)) || net.ParseIP(host) == nil || !net.ParseIP(host).Equal(net.ParseIP(g.config.PublicIP)) {
				http.NotFound(w, r)
				return
			}
		}
		state := g.store.snapshot()
		var selected *ProxyRule
		for i := range state.Rules {
			rule := &state.Rules[i]
			if rule.Enabled {
				if ipEntry {
					if (port == 443 && rule.IPDefault) || (port != 443 && rule.IPPort == port) {
						selected = rule
					}
					if selected != nil {
						break
					}
					continue
				}
				for _, d := range rule.Domains {
					if d == host {
						selected = rule
						break
					}
				}
			}
			if selected != nil {
				break
			}
		}
		if selected == nil {
			http.NotFound(w, r)
			return
		}
		if !ipEntry && selected.HTTPSRedirect && r.Header.Get("X-Forwarded-Proto") != "https" {
			issued := false
			if selected.ManagedTLS && g.local != nil {
				_, _, e := g.local.selectCertificate(certificates.Selection{Asset: selected.CertificateAsset, Domain: host, Usage: "proxy"})
				issued = e == nil
			}
			for _, c := range state.Certificates {
				if certificateCovers(c.Domain, host) && c.Installed {
					issued = true
				}
			}
			if issued {
				http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
				return
			}
		}
		if !ipEntry && selected.ManagedTLS {
			if g.local == nil {
				http.Error(w, "Certificate unavailable", 503)
				return
			}
			if _, _, e := g.local.selectCertificate(certificates.Selection{Asset: selected.CertificateAsset, Domain: host, Usage: "proxy"}); e != nil {
				http.Error(w, "Certificate authorization unavailable", 503)
				return
			}
		}
		b, ok := g.choose(*selected)
		if !ok {
			httpx.Reply(w, 503, map[string]string{"error": "no healthy backend"})
			return
		}
		key := backendKey(b, *selected)
		defer func() { g.mu.Lock(); g.active[key]--; g.mu.Unlock() }()
		node := g.nodePolicies()[b.NodeID]
		target, err := nodeURL(node)
		if err != nil {
			httpx.Reply(w, 503, map[string]string{"error": "node is unavailable"})
			return
		}
		p := proxy(target, node.Token)
		p.Transport = g.nodeTransport(b.NodeID, node)
		base := p.Rewrite
		p.Rewrite = func(pr *httputil.ProxyRequest) {
			base(pr)
			pr.Out.Header.Set(targetHeader, b.Target)
			if selected.PreserveHost {
				pr.Out.Header.Set(originHostHeader, r.Host)
			}
			if ip := r.Header.Get("X-Real-IP"); net.ParseIP(ip) != nil {
				pr.Out.Header.Set("X-Forwarded-For", ip)
			}
			if proto := r.Header.Get("X-Forwarded-Proto"); proto == "http" || proto == "https" {
				pr.Out.Header.Set("X-Forwarded-Proto", proto)
			}
		}
		req := r.Clone(r.Context())
		if g.plane != nil && g.plane.active {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			req = req.WithContext(ctx)
			go g.watchPublishedRoute(ctx, cancel, *selected, b, host, port, ipEntry)
		}
		u := *r.URL
		req.URL = &u
		req.URL.Path = "/forward" + r.URL.Path
		if r.URL.RawPath != "" {
			req.URL.RawPath = "/forward" + r.URL.RawPath
		}
		p.ServeHTTP(w, req)
	})
}

func healthHost(rule ProxyRule) string {
	if rule.PreserveHost && len(rule.Domains) > 0 {
		return rule.Domains[0]
	}
	return ""
}
func backendKey(b Backend, rule ProxyRule) string {
	return b.NodeID + "|" + b.Target + "|" + rule.HealthPath + "|" + healthHost(rule)
}
func (g *Gateway) choose(rule ProxyRule) (Backend, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ready := []Backend{}
	total := 0
	for _, b := range rule.Backends {
		online := g.now().Before(g.leases[b.NodeID].Expires)
		if !online && g.plane != nil && g.plane.active && g.plane.cached() {
			online = len(g.plane.nodeSources(b.NodeID)) > 0
		}
		if online && g.probes[backendKey(b, rule)].Healthy && g.now().Sub(g.probes[backendKey(b, rule)].CheckedAt) < 20*time.Second {
			ready = append(ready, b)
			total += b.Weight
		}
	}
	if len(ready) == 0 {
		return Backend{}, false
	}
	seq := g.sequences[rule.ID]
	g.sequences[rule.ID]++
	var chosen Backend
	if rule.Algorithm == "least_conn" {
		chosen = ready[int(seq%uint64(len(ready)))]
		best := g.active[backendKey(chosen, rule)]
		for _, b := range ready {
			n := g.active[backendKey(b, rule)]
			if n*chosen.Weight < best*b.Weight {
				chosen = b
				best = n
			}
		}
	} else {
		slot := int(seq % uint64(total))
		for _, b := range ready {
			if slot < b.Weight {
				chosen = b
				break
			}
			slot -= b.Weight
		}
	}
	g.active[backendKey(chosen, rule)]++
	g.requests++
	return chosen, true
}

func (g *Gateway) wakeProbes() {
	select {
	case g.probeWake <- struct{}{}:
	default:
	}
}
func (g *Gateway) checkBackends(ctx context.Context) {
	state := g.store.snapshot()
	jobs := map[string]struct {
		b    Backend
		path string
		host string
	}{}
	for _, r := range state.Rules {
		if r.Enabled {
			for _, b := range r.Backends {
				jobs[backendKey(b, r)] = struct {
					b    Backend
					path string
					host string
				}{b, r.HealthPath, healthHost(r)}
			}
		}
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for key, job := range jobs {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(key string, b Backend, path, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			node := g.nodePolicies()[b.NodeID]
			req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(node.AgentURL, "/")+"/forward"+path, nil)
			if err != nil {
				return
			}
			req.Header.Set(tunnelTokenHeader, node.Token)
			req.Header.Set(targetHeader, b.Target)
			req.Header.Set(originHostHeader, host)
			start := g.now()
			client := &http.Client{Transport: g.nodeTransport(b.NodeID, node), Timeout: 5 * time.Second, CheckRedirect: g.client.CheckRedirect}
			resp, err := client.Do(req)
			p := Probe{CheckedAt: start, LatencyMS: g.now().Sub(start).Milliseconds()}
			if err == nil {
				p.Status = resp.StatusCode
				p.Healthy = resp.StatusCode >= 200 && resp.StatusCode < 400
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
			g.mu.Lock()
			g.probes[key] = p
			g.mu.Unlock()
		}(key, job.b, job.path, job.host)
	}
	wg.Wait()
	g.mu.Lock()
	for key := range g.probes {
		if _, ok := jobs[key]; !ok {
			delete(g.probes, key)
		}
	}
	g.mu.Unlock()
}
func (g *Gateway) probeLoop(ctx context.Context) {
	timer := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	for {
		g.checkBackends(ctx)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-g.probeWake:
		}
	}
}
func RunGateway(ctx context.Context, c GatewayConfig) error {

	g, err := NewGateway(c)
	if err != nil {
		return err
	}
	if err := observability.Local.Open(filepath.Join(filepath.Dir(c.StatePath), "logs")); err != nil {
		slog.Warn("local log persistence unavailable", "error", err)
	}
	return g.run(ctx)
}
func (g *Gateway) run(ctx context.Context) error {
	c := g.config
	defer g.closeReverse()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go g.probeLoop(ctx)
	go g.metrics.Run(ctx, g.performanceCounters)
	slog.Info("gateway starting", "console", c.ConsoleListen, "control", c.ControlListen)
	servers := []*http.Server{httpx.Server(c.ConsoleListen, g.ConsoleHandler())}
	if g.roles.Has("coordinator") {
		servers = append(servers, httpx.Server(c.ControlListen, g.clusterGate(g.ControlHandler())))
	}
	if g.roles.Has("gateway") {
		servers = append(servers, httpx.Server(c.PublicListen, g.PublicHandler()))
	}
	if c.IPListen != "" && g.roles.Has("gateway") {
		servers = append(servers, httpx.Server(c.IPListen, g.IPHandler()))
	}
	return serve(ctx, servers...)
}
