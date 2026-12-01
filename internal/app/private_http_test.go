package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"stunturn/internal/certificates"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

func privateFixture(t *testing.T, target string) (*resourceState, model.AccessBinding) {
	t.Helper()
	local := model.Service{ID: "private-web", Name: "Private web", Kind: "private-http", Target: model.PrivateHTTPTarget("private-web"), Enabled: true, HTTP: &model.PrivateHTTP{Path: "/app/", StripPrefix: true, Backends: []model.HTTPBackend{{Target: target, Scheme: "http", Weight: 1}}}}
	def, e := publishedDefinition("test-network", "provider", local)
	if e != nil {
		t.Fatal(e)
	}
	s := &resourceState{Schema: 8, Network: "test-network", Services: []publishedService{{Definition: def, Local: local}}}
	g, e := createResourceGrant(s, grantRequest{ID: security.RandomID(), Service: def.Ref, Consumer: "*", Audience: "members", Limits: model.ResourceLimits{Sessions: 2, ByPayload: map[model.Payload]int{model.Stream: 2}}})
	if e != nil {
		t.Fatal(e)
	}
	s.Grants = []model.AccessGrant{g}
	b := model.AccessBinding{Schema: 1, Name: "Private web", Ref: model.ResourceRef{Network: s.Network, ID: security.RandomID(), Revision: security.RandomID()}, Grant: g.Ref, Consumer: "consumer", Profile: connectivity.StreamWireGuardProfile, PathPolicy: "https", Enabled: true, Access: model.AccessSpec{Mode: "port", Protocol: "tcp", Listen: "127.0.0.1:18080"}}
	return s, b
}
func TestPrivateHTTPAudienceProjectionAndPersistenceFence(t *testing.T) {
	s, b := privateFixture(t, "127.0.0.1:8080")
	if e := s.validate(); e != nil {
		t.Fatal(e)
	}
	if _, e := resourceRule(s, b); e == nil {
		t.Fatal("raw wildcard executed without authenticated projection")
	}
	for _, id := range []string{"consumer", "future-member"} {
		view := resourceViewFor(s, id)
		if e := view.validate(); e != nil {
			t.Fatal(e)
		}
		b.Consumer = id
		r, e := resourceRule(view, b)
		if e != nil {
			t.Fatal(e)
		}
		if r.Consumer != id || r.ResourceGrant.Consumer != id {
			t.Fatal("wrong identity")
		}
		if e := validateExecution(r); e != nil {
			t.Fatal(e)
		}
		for _, profile := range []string{connectivity.SSHProfile, connectivity.ShadowsocksProfile} {
			bb := b
			bb.Profile = profile
			r, e := resourceRule(view, bb)
			if e != nil {
				t.Fatal(profile, e)
			}
			if e := validateExecution(r); e != nil {
				t.Fatal(profile, e)
			}
		}
		if _, e := json.Marshal(DiskState{Resources: view}); e == nil {
			t.Fatal("projection persisted as authority")
		}
		if resourceTransition(s, view) == nil {
			t.Fatal("projection promoted")
		}
	}
	if s.Grants[0].Consumer != "*" {
		t.Fatal("projection mutated authority")
	}
	forged := cloneResources(t, s)
	forged.Grants[0].Consumer = "consumer"
	if forged.validate() == nil {
		t.Fatal("unmarked projection accepted")
	}
	forged = cloneResources(t, s)
	forged.Schema = 7
	if forged.validate() == nil {
		t.Fatal("downgrade accepted")
	}
}
func TestPrivateHTTPDataAccessHeadersRevocationAndExport(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			c, e := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if e != nil {
				return
			}
			defer c.CloseNow()
			for {
				typ, p, e := c.Read(r.Context())
				if e != nil {
					return
				}
				if c.Write(r.Context(), typ, p) != nil {
					return
				}
			}
		}
		if r.Header.Get("X-OmniLink-Source-Node") != "consumer" || r.Header.Get("X-OmniLink-Forged") != "" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("untrusted source propagated")
		}
		io.WriteString(w, r.URL.RequestURI())
	}))
	defer backend.Close()
	s, b := privateFixture(t, strings.TrimPrefix(backend.URL, "http://"))
	view := resourceViewFor(s, b.Consumer)
	rule, e := resourceRule(view, b)
	if e != nil {
		t.Fatal(e)
	}
	m := managerFixture(t)
	m.identity.NodeID = rule.Provider
	m.peering.services = []model.Service{s.Services[0].Local}
	m.peering.rules[rule.ID] = rule
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		return m.dialPeerTarget(ctx, rule, rule.ServicePolicy.Target)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	req, _ := http.NewRequest("GET", "http://private.test/app/test?q=1", nil)
	req.Header.Set("X-OmniLink-Source-Node", "attacker")
	req.Header.Set("X-OmniLink-Forged", "yes")
	req.Header.Set("Forwarded", "for=attacker")
	req.Header.Set("X-Forwarded-For", "attacker")
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(raw) != "/test?q=1" {
		t.Fatal(res.StatusCode, string(raw))
	}
	c, _, e := websocket.Dial(ctx, "ws://private.test/app/ws", &websocket.DialOptions{HTTPClient: client})
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	if e = c.Write(ctx, websocket.MessageText, []byte("hello")); e != nil {
		t.Fatal(e)
	}
	_, p, e := c.Read(ctx)
	if e != nil || string(p) != "hello" {
		t.Fatal(e, string(p))
	}
	m.peering.mu.Lock()
	delete(m.peering.rules, rule.ID)
	m.peering.mu.Unlock()
	read, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if _, _, e = c.Read(read); e == nil || read.Err() != nil {
		t.Fatal("idle revoked connection not promptly closed", e)
	}
	if _, e = m.dialPeerTarget(ctx, rule, rule.ServicePolicy.Target); e == nil {
		t.Fatal("revoked grant dialed")
	}
	// Private bindings remain non-exportable even while the authority lease is unavailable.
	consumer := managerFixture(t)
	consumer.identity.NodeID = b.Consumer
	consumer.bindings.disk.Consumer = b.Consumer
	consumer.bindings.disk.Bindings = []model.AccessBinding{b}
	consumer.acceptResourceView(view, time.Now().Add(time.Minute))
	if consumer.publicTargetAllowed(b.Access.Listen) {
		t.Fatal("private binding export allowed")
	}
	if consumer.publicTargetAllowed("127.0.0.2:18080") {
		t.Fatal("loopback alias bypass")
	}
	consumer.acceptResourceView(nil, time.Time{})
	if consumer.publicTargetAllowed(b.Access.Listen) {
		t.Fatal("expired cache unprotected live private listener")
	}
	if !consumer.publicTargetAllowed("127.0.0.1:18081") {
		t.Fatal("unrelated port blocked")
	}
}
func TestPrivateHTTPAuthorityOwnerPolicyAndFutureMembers(t *testing.T) {
	g, server := enrollmentFixture(t)
	g.config.ResourceContracts = true
	join := func() *ClientManager {
		m := managerFixture(t)
		r := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": server.URL, "name": "private-test", "code": mintInvite(t, g)}, clientLogin(t, m))
		if r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		return m
	}
	provider, consumer := join(), join()
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "test-network")
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/private-http/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	s, b := privateFixture(t, "127.0.0.1:8080")
	local := s.Services[0].Local
	r := call(provider.Handler(), "POST", "/api/services", local, clientLogin(t, provider))
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	local = provider.peerReport().Services[0]
	ref := publishTestResource(t, provider, local.ID)
	in := privateAccessRequest{ID: security.RandomID(), Service: ref, Mode: "members", Limit: 2}
	if r := call(g.ConsoleHandler(), "POST", "/node-api/resources/private-access", in, nil); r.Code != 401 {
		t.Fatal("anonymous policy update", r.Code)
	}
	if r := call(g.ConsoleHandler(), "POST", "/node-api/resources/private-access", in, nodeTestAuth(consumer)); r.Code != 409 {
		t.Fatal("non-owner policy update", r.Code)
	}
	for i := 0; i < 2; i++ {
		if r := call(g.ConsoleHandler(), "POST", "/node-api/resources/private-access", in, nodeTestAuth(provider)); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
	}
	if len(g.store.snapshot().Resources.Grants) != 1 {
		t.Fatal("retry duplicated group grant")
	}
	in.ID = security.RandomID()
	if r := call(g.ConsoleHandler(), "POST", "/node-api/resources/private-access", in, nodeTestAuth(provider)); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if len(g.store.snapshot().Resources.Grants) != 1 || !g.store.snapshot().Resources.Grants[0].Enabled {
		t.Fatal("unchanged policy replaced active grant")
	}

	future := join()
	for _, m := range []*ClientManager{provider, consumer, future} {
		if r := call(g.ConsoleHandler(), "POST", "/node-api/peer-config", m.peerReport(), nodeTestAuth(m)); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
	}
	attach := func(m *ClientManager) {
		v := resourceViewFor(g.store.snapshot().Resources, m.snapshot().NodeID)
		for _, gr := range v.Grants {
			if !gr.Enabled {
				continue
			}
			b.Grant = gr.Ref
			b.Consumer = m.snapshot().NodeID
			m.bindings.disk.Consumer = b.Consumer
			m.bindings.disk.Bindings = []model.AccessBinding{b}
			if r := call(g.ConsoleHandler(), "POST", "/node-api/peer-config", m.peerReport(), nodeTestAuth(m)); r.Code != 200 {
				t.Fatal(r.Body.String())
			}
		}
	}
	attach(consumer)
	attach(future)
	if len(g.runtimePeerRules()) != 2 {
		t.Fatal("future enrolled member not admitted", len(g.runtimePeerRules()))
	}
	in.ID = security.RandomID()
	in.Mode = "selected"
	in.Consumers = []string{consumer.snapshot().NodeID}
	if r := call(g.ConsoleHandler(), "POST", "/node-api/resources/private-access", in, nodeTestAuth(provider)); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if len(g.runtimePeerRules()) != 0 {
		t.Fatal("old group binding survived policy replacement")
	}
	attach(consumer)
	if len(g.runtimePeerRules()) != 1 {
		t.Fatal("selected member failed")
	}
	// A forged binding cannot borrow another member's projection.
	forged := consumer.peerReport()
	forged.Bindings[0].Consumer = future.snapshot().NodeID
	if r := call(g.ConsoleHandler(), "POST", "/node-api/peer-config", forged, nodeTestAuth(consumer)); r.Code == 200 {
		t.Fatal("binding identity forgery accepted")
	}
	if e := g.store.update(func(d *DiskState) error {
		for i, n := range d.Nodes {
			if n.ID == consumer.snapshot().NodeID {
				d.Nodes = append(d.Nodes[:i], d.Nodes[i+1:]...)
				break
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if len(g.runtimePeerRules()) != 0 {
		t.Fatal("removed member retained runtime authorization")
	}
	if r := call(g.ConsoleHandler(), "GET", "/node-api/private-members", nil, nodeTestAuth(consumer)); r.Code != 401 {
		t.Fatal("revoked identity discovered members", r.Code)
	}
}

func TestPrivateHTTPControlFaultKeepsAuthorizedTrafficAndExpires(t *testing.T) {
	ctx, gs, servers, stop := replicatedCoordinators(t)
	for _, g := range gs {
		g.config.ResourceContracts = true
	}
	peers := gs[0].plane.peers()
	if e := gs[0].store.update(func(d *DiskState) error {
		d.ControlPeers = append(d.ControlPeers[:0:0], peers...)
		for i := range d.ControlPeers {
			if d.ControlPeers[i].ID != "a" {
				d.ControlPeers[i].Roles = []string{"controller"}
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	provider, consumer := managerFixture(t), managerFixture(t)
	for _, m := range []*ClientManager{provider, consumer} {
		m.config.CoordinatorConnections = 1
		if r := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[0].URL, "name": "private-fault", "code": mintInvite(t, gs[0])}, clientLogin(t, m)); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		go m.maintain(ctx)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "private-ok") }))
	defer backend.Close()
	fixture, _ := privateFixture(t, strings.TrimPrefix(backend.URL, "http://"))
	if r := call(provider.Handler(), "POST", "/api/services", fixture.Services[0].Local, clientLogin(t, provider)); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	cookie, csrf := login(t, gs[0])
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, gs[0], auth, "authority-fault-network")
	if r := call(gs[0].ConsoleHandler(), "POST", "/api/resources/private-http/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	ref := publishTestResource(t, provider, provider.peerReport().Services[0].ID)
	policy := privateAccessRequest{ID: security.RandomID(), Service: ref, Mode: "members", Limit: 8}
	if r := call(gs[0].ConsoleHandler(), "POST", "/node-api/resources/private-access", policy, nodeTestAuth(provider)); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	waitFor(t, func() bool {
		consumer.bindings.mu.Lock()
		defer consumer.bindings.mu.Unlock()
		return consumer.bindings.view != nil && len(consumer.bindings.view.Grants) == 1
	})
	view := resourceViewFor(gs[0].store.snapshot().Resources, consumer.snapshot().NodeID)
	grant := view.Grants[0]
	spec := model.AccessSpec{Mode: "port", Protocol: "tcp", Listen: accessTestAddress(t)}
	b := bindTestResource(t, consumer, clientLogin(t, consumer), grant, spec)
	ready := func(binding model.AccessBinding) {
		t.Helper()
		deadline := time.Now().Add(18 * time.Second)
		for time.Now().Before(deadline) {
			for _, s := range consumer.peerReport().Statuses {
				if s.Listen == binding.Access.Listen && s.State == "ready" {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("private binding not ready", consumer.peerReport().Statuses)
	}
	ready(b)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 4 * time.Second}
	defer client.CloseIdleConnections()
	request := func(address string) error {
		res, e := client.Get("http://" + address + "/app/test")
		if e != nil {
			return e
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(res.Body)
		if e != nil {
			return e
		}
		if res.StatusCode != 200 || string(raw) != "private-ok" {
			return fmt.Errorf("private response %d: %s", res.StatusCode, raw)
		}
		return nil
	}
	if e := request(spec.Listen); e != nil {
		t.Fatal(e)
	}
	if e := gs[0].plane.transfer(ctx, "c"); e != nil {
		t.Fatal(e)
	}
	if e := request(spec.Listen); e != nil {
		t.Fatal("leader handoff interrupted private HTTP", e)
	}
	waitFor(t, func() bool { return gs[0].plane.until().After(time.Now().Add(25 * time.Second)) })
	stop(1)
	stop(2)
	deadline := time.Now().Add(8 * time.Second)
	for gs[0].cluster.Quorum() == nil && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	policy.ID = security.RandomID()
	policy.Mode = "selected"
	policy.Consumers = []string{consumer.snapshot().NodeID}
	if r := call(gs[0].ConsoleHandler(), "POST", "/node-api/resources/private-access", policy, nodeTestAuth(provider)); r.Code == 200 {
		t.Fatal("minority changed private access policy")
	}
	if e := request(spec.Listen); e != nil {
		t.Fatal("quorum loss interrupted valid private connection", e)
	}
	before := model.Digest(gs[0].store.snapshot().Resources)
	spec2 := spec
	spec2.Listen = accessTestAddress(t)
	b2 := bindTestResource(t, consumer, clientLogin(t, consumer), grant, spec2)
	ready(b2)
	if e := request(spec2.Listen); e != nil {
		t.Fatal("cached membership grant could not create local binding", e)
	}
	if before != model.Digest(gs[0].store.snapshot().Resources) {
		t.Fatal("local binding mutated authority")
	}
	deadline = time.Now().Add(42 * time.Second)
	for time.Now().Before(deadline) {
		if request(spec.Listen) != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("private grant never expired without quorum")
}

func TestPrivateHTTPCertificateSelectionAndRevocation(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "tls-private") }))
	defer backend.Close()
	s, b := privateFixture(t, strings.TrimPrefix(backend.URL, "http://"))
	local := s.Services[0].Local
	local.HTTP.Domain = "private.example.com"
	local.HTTP.TLS = true
	local.HTTP.CertificateAsset = "private-cert"
	def, e := publishedDefinition(s.Network, "provider", local)
	if e != nil {
		t.Fatal(e)
	}
	s.Services = []publishedService{{Definition: def, Local: local}}
	s.Grants[0].Service = def.Ref
	rule, e := resourceRule(resourceViewFor(s, b.Consumer), b)
	if e != nil {
		t.Fatal(e)
	}
	m := managerFixture(t)
	m.identity.NodeID = rule.Provider
	m.peering.services = []model.Service{local}
	m.peering.rules[rule.ID] = rule
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, e := m.dialPeerTarget(ctx, rule, local.Target); e == nil {
		t.Fatal("missing certificate fell back to anonymous HTTP")
	}
	material := tlsMaterial(t, "private.example.com", 42)
	if e := m.certs.store.Update(func(d *certificates.Disk) error {
		d.Entries = []certificates.Entry{{ID: "private-cert", Name: "Private", Domains: []string{"private.example.com"}, Source: certificates.Source{Kind: "import"}, Material: material, Generation: 1}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(material.Certificate))
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return m.dialPeerTarget(ctx, rule, local.Target)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	res, e := client.Get("https://private.example.com/app/test")
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(raw) != "tls-private" {
		t.Fatal(res.StatusCode, string(raw))
	}
	if e := m.certs.store.Update(func(d *certificates.Disk) error { d.Entries = nil; return nil }); e != nil {
		t.Fatal(e)
	}
	if m.checkFixedService(rule, local.Target) == nil {
		t.Fatal("revoked certificate retained active authorization")
	}
	if res, e := client.Get("https://private.example.com/app/test"); e == nil {
		res.Body.Close()
		t.Fatal("revoked certificate served private request")
	}
}

func TestPrivateHTTPWeightedBackendsIndependentServices(t *testing.T) {
	backends := []*httptest.Server{}
	for _, name := range []string{"one", "two"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, name) }))
		defer s.Close()
		backends = append(backends, s)
	}
	m := managerFixture(t)
	m.identity.NodeID = "provider"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clients := []*http.Client{}
	for i := 0; i < 2; i++ {
		s, b := privateFixture(t, strings.TrimPrefix(backends[0].URL, "http://"))
		local := s.Services[0].Local
		local.ID = fmt.Sprintf("service-%d", i)
		local.Target = model.PrivateHTTPTarget(local.ID)
		local.HTTP.Backends = append(local.HTTP.Backends, model.HTTPBackend{Target: strings.TrimPrefix(backends[1].URL, "http://"), Scheme: "http", Weight: 2})
		def, e := publishedDefinition(s.Network, "provider", local)
		if e != nil {
			t.Fatal(e)
		}
		s.Services = []publishedService{{Definition: def, Local: local}}
		s.Grants[0].Service = def.Ref
		rule, e := resourceRule(resourceViewFor(s, b.Consumer), b)
		if e != nil {
			t.Fatal(e)
		}
		m.peering.services = append(m.peering.services, local)
		m.peering.rules[rule.ID] = rule
		tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return m.dialPeerTarget(ctx, rule, local.Target)
		}}
		defer tr.CloseIdleConnections()
		clients = append(clients, &http.Client{Transport: tr, Timeout: 2 * time.Second})
	}
	counts := []map[string]int{{}, {}}
	for round := 0; round < 12; round++ {
		for i, client := range clients {
			r, e := client.Get("http://private.test/app/test")
			if e != nil {
				t.Fatal(e)
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			counts[i][string(b)]++
		}
	}
	for i, count := range counts {
		if count["one"] != 4 || count["two"] != 8 {
			t.Fatal("cross-service traffic distorted weights", i, count)
		}
	}
}
