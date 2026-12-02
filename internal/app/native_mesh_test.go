package app

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"stunturn/internal/connectivity"
	"stunturn/internal/mesh"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/security"
	"testing"
	"time"
)

func nativeFixture(t *testing.T, networks ...string) (*resourceState, model.AccessBinding) {
	t.Helper()
	s := &resourceState{Schema: 5, Network: "test-network"}
	if len(networks) > 0 {
		s.Network = networks[0]
	}
	for i, owner := range []string{"provider", "consumer"} {
		a := testSourceAllocation(s.Network, owner, []string{"10.247.0.1/32", "10.247.0.2/32"}[i], []string{"fd42:247::1/128", "fd42:247::2/128"}[i])
		s.Addresses = append(s.Addresses, a)
	}
	source := func(a model.AddressAllocation) model.SourceAuthorization {
		return model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}
	}
	local := model.Service{ID: "mesh", Name: "Mesh", Kind: "network", Enabled: true, Network: &model.NetworkPolicy{Targets: source(s.Addresses[0]), Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}}
	def, err := publishedDefinition(s.Network, "provider", local)
	if err != nil {
		t.Fatal(err)
	}
	s.Services = []publishedService{{Definition: def, Local: local}}
	sources := source(s.Addresses[1])
	g, err := createResourceGrant(s, grantRequest{ID: security.RandomID(), Service: def.Ref, Consumer: "consumer", Sources: &sources})
	if err != nil {
		t.Fatal(err)
	}
	s.Grants = []model.AccessGrant{g}
	b := model.AccessBinding{Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: security.RandomID(), Revision: security.RandomID()}, Grant: g.Ref, Consumer: "consumer", Profile: "omnilink-wireguard-v1", PathPolicy: "https", Enabled: true, Access: model.AccessSpec{Mode: "mesh", Protocol: "ip-native", Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Adapters: []string{connectivity.NativePacketAdapter}}}
	return s, b
}
func TestNativeMeshOwnershipAndCapability(t *testing.T) {
	s, b := nativeFixture(t)
	if e := s.validate(); e != nil {
		t.Fatal(e)
	}
	rule, e := resourceRule(s, b)
	if e != nil {
		t.Fatal(e)
	}
	if e = validateExecution(rule); e != nil {
		t.Fatal(e)
	}
	if rule.Protocol != "route" || rule.Targets == nil || rule.Execution.Pipeline.Encoding != "native-ip-v1" {
		t.Fatal("native executor not selected")
	}
	for _, owner := range []string{"provider", "consumer"} {
		v := resourceViewFor(s, owner)
		if e := v.validate(); e != nil {
			t.Fatal(owner, e)
		}
		if len(v.Addresses) != 2 {
			t.Fatal("missing ownership proof", owner)
		}
	}
	for name, mutate := range map[string]func(*resourceState){"target revoke": func(x *resourceState) { x.Addresses[0].Enabled = false }, "source revoke": func(x *resourceState) { x.Addresses[1].Enabled = false }, "target expire": func(x *resourceState) { x.Addresses[0].ExpiresAt = time.Now().Add(-time.Second) }, "grant revoke": func(x *resourceState) { x.Grants[0].Enabled = false }, "target owner": func(x *resourceState) { x.Addresses[0].Owner = "other" }} {
		t.Run(name, func(t *testing.T) {
			x := cloneResources(t, s)
			mutate(x)
			if _, e := resourceRule(x, b); e == nil {
				t.Fatal("invalid authority executable")
			}
		})
	}
	target := *rule.Targets
	target.Prefixes = []string{"10.0.0.0/8"}
	rule.Targets = &target
	if validateExecution(rule) == nil {
		t.Fatal("target scope forgery")
	}
	b.Access.Adapters = nil
	if _, e := resourceRule(s, b); e == nil {
		t.Fatal("implicit native stream adaptation")
	}
	s.Schema = 4
	if e := s.validate(); e == nil {
		t.Fatal("old schema accepted native network")
	}
}
func TestNativeMeshAutomaticBindingsUseOnlyGrants(t *testing.T) {
	s, _ := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	c := meshConfig{Enabled: true, AutoConnect: true, Network: s.Network, Ownership: *s.Grants[0].Sources, Addresses: s.Addresses[1].Prefixes, Interface: "ol-mesh", Table: 24000, Path: "https", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
	if e := validateMeshConfig(c, s, "consumer", time.Now()); e != nil {
		t.Fatal(e)
	}
	m.native.Config = c
	if e := m.meshBindings(c); e != nil {
		t.Fatal(e)
	}
	if len(m.bindings.disk.Bindings) != 1 {
		t.Fatal("grant not bound")
	}
	first := model.Digest(m.bindings.disk)
	if e := m.meshBindings(c); e != nil || first != model.Digest(m.bindings.disk) {
		t.Fatal("reconciliation not idempotent", e)
	}
	if len(m.meshNames()) != 1 {
		t.Fatal("authorized DNS absent")
	}
	s.Grants[0].Enabled = false
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	if len(m.meshNames()) != 0 {
		t.Fatal("revoked DNS visible")
	}
	if e := m.meshBindings(c); e != nil || len(m.bindings.disk.Bindings) != 0 {
		t.Fatal("revoked binding retained", e)
	}
}

func TestNativeMeshGrantsAreAtomicAndIdempotent(t *testing.T) {
	g := newTestGateway(t)
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	s, _ := nativeFixture(t)
	s.Grants = nil
	// Give both nodes their own published network service.
	local := s.Services[0].Local
	copyPolicy := *local.Network
	copyPolicy.Targets = model.SourceAuthorization{RoutingDomain: s.Addresses[1].RoutingDomain, Allocations: []model.ResourceRef{s.Addresses[1].Ref}, Prefixes: s.Addresses[1].Prefixes}
	local.Network = &copyPolicy
	def, e := publishedDefinition(s.Network, "consumer", local)
	if e != nil {
		t.Fatal(e)
	}
	s.Services = append(s.Services, publishedService{Definition: def, Local: local})
	if e := g.store.update(func(d *DiskState) error {
		d.Resources = s
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "consumer"}, EnrolledNode{ID: "provider"})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	request := meshGrantRequest{ID: security.RandomID(), Services: []model.ResourceRef{s.Services[0].Definition.Ref, def.Ref}}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/mesh-grants", request, nil); r.Code == 200 {
		t.Fatal("unauthenticated Mesh authorization")
	}
	bad := request
	bad.Services = []model.ResourceRef{def.Ref, def.Ref}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/mesh-grants", bad, auth); r.Code != 409 || len(g.store.snapshot().Resources.Grants) != 0 {
		t.Fatal("partial/duplicate Mesh authorization", r.Body.String())
	}
	first := call(g.ConsoleHandler(), "POST", "/api/resources/mesh-grants", request, auth)
	if first.Code != 200 {
		t.Fatal(first.Body.String())
	}
	if len(g.store.snapshot().Resources.Grants) != 2 {
		t.Fatal("not bidirectional")
	}
	retry := call(g.ConsoleHandler(), "POST", "/api/resources/mesh-grants", request, auth)
	if retry.Code != 200 || first.Body.String() != retry.Body.String() || len(g.store.snapshot().Resources.Grants) != 2 {
		t.Fatal("retry created duplicate edges")
	}
}
func TestNativeMeshSchemaRolloutFence(t *testing.T) {
	_, gs, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"b": 4})
	g := gs[0]
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	before := model.Digest(g.store.snapshot().Resources)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/native-network/activate", map[string]bool{}, auth)
	if r.Code != 409 || before != model.Digest(g.store.snapshot().Resources) {
		t.Fatal("schema5 accepted old reader", r.Code, r.Body.String())
	}
}

func TestNativeMeshLocalScopeAndManagedIntent(t *testing.T) {
	s, b := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	c := meshConfig{Enabled: true, AutoConnect: true, Network: s.Network, Ownership: *s.Grants[0].Sources, Addresses: s.Addresses[1].Prefixes, Interface: "ol-mesh", Table: 24500, Path: "auto", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
	m.native.Config = c
	p, e := resourceRule(s, b)
	if e != nil {
		t.Fatal(e)
	}
	if nativeLocalScope(c, p, "consumer") != nil {
		t.Fatal("valid local scope")
	}
	c.Ownership.Prefixes = []string{s.Addresses[1].Prefixes[0]}
	if nativeLocalScope(c, p, "consumer") == nil {
		t.Fatal("local selection expanded")
	}
	if e = m.meshBindings(c); e != nil || len(m.bindings.disk.Bindings) != 0 {
		t.Fatal("auto-bound wider sources", e)
	}
	c.Ownership = *s.Grants[0].Sources
	if e = m.meshBindings(c); e != nil {
		t.Fatal(e)
	}
	managed := m.bindings.disk.Bindings[0]
	r := call(m.Handler(), "DELETE", "/api/bindings/"+managed.Ref.ID, bindingRequest{ID: security.RandomID(), Expected: managed.Ref.Revision}, clientLogin(t, m))
	if r.Code != 409 {
		t.Fatal("managed binding deleted and would silently reappear", r.Code, r.Body.String())
	}
}

func TestNativeMeshPreviewDoesNotWithdrawRunningInterface(t *testing.T) {
	s, b := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.bindings.disk.Network = s.Network
	m.bindings.disk.Consumer = "consumer"
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	c := meshConfig{Enabled: true, Network: s.Network, Ownership: *s.Grants[0].Sources, Addresses: s.Addresses[1].Prefixes, Interface: "ol-mesh", Table: 24500, Path: "https", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
	m.native.Config = c
	p, e := resourceRule(s, b)
	if e != nil {
		t.Fatal(e)
	}
	m.peering.rules[p.ID] = p
	req, _, e := m.meshRequest(c)
	if e != nil {
		t.Fatal(e)
	}
	socketDir, e := os.MkdirTemp("", "mesh-preview-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(socketDir)
	m.config.NetworkSocket = filepath.Join(socketDir, "s")
	listener, e := net.Listen("unix", m.config.NetworkSocket)
	if e != nil {
		t.Fatal(e)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/status" {
			t.Error("preview mutated/replanned live interface", r.Method, r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{"transactions": []network.Status{{Owner: req.Owner, AppliedRevision: req.Revision, Phase: "confirmed"}}})
	})}
	go server.Serve(listener)
	defer server.Close()
	for _, table := range []int{24500, 24501} {
		c.Table = table
		r := call(m.Handler(), "POST", "/api/mesh/plan", c, clientLogin(t, m))
		if r.Code != 200 {
			t.Fatal(r.Code, r.Body.String())
		}
		var v struct {
			Preview bool `json:"preview_only"`
			Rebuild bool `json:"reconcile_required"`
		}
		json.Unmarshal(r.Body.Bytes(), &v)
		if !v.Preview || v.Rebuild != (table == 24501) {
			t.Fatal("incorrect diff", v)
		}
		if m.native.config().Table != 24500 {
			t.Fatal("preview saved intent")
		}
	}
}

func TestNativeMeshKernelIntentIndependentOfSessionPath(t *testing.T) {
	for i, who := range []string{"provider", "consumer"} {
		t.Run(who, func(t *testing.T) {
			s, b := nativeFixture(t)
			m := managerFixture(t)
			m.identity.NodeID = who
			m.bindings.disk.Network, m.bindings.disk.Consumer = s.Network, who
			if who == "consumer" {
				m.bindings.disk.Bindings = []model.AccessBinding{b}
			} else {
				m.peering.services = []model.Service{s.Services[0].Local}
			}
			m.acceptResourceView(s, time.Now().Add(time.Minute))
			a := s.Addresses[i]
			c := meshConfig{Enabled: true, Network: s.Network, Ownership: model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, Addresses: a.Prefixes, Interface: "ol-mesh", Table: 24500, Path: "auto", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
			m.native.Config = c
			before, _, err := m.meshRequest(c)
			if err != nil {
				t.Fatal(err)
			}
			// No negotiated workers exist. Local path intent may change before the
			// coordinator reports the replacement assignment; neither is kernel ACL.
			c.Path = "https"
			c.RoutePreferences = []mesh.Preference{{Node: "provider", Profile: connectivity.NativeQUICProfile, Metric: 10}}
			if who == "consumer" {
				m.bindings.disk.Bindings[0].PathPolicy = c.Path
				m.bindings.disk.Bindings[0].Ref.Revision = security.RandomID()
			}
			after, _, err := m.meshRequest(c)
			if err != nil || before.Revision != after.Revision {
				t.Fatal("path changed kernel policy", err)
			}
			if len(m.peering.rules) != 0 || len(m.peering.leases) != 0 {
				t.Fatal("policy projection created session state")
			}
			if who == "provider" && len(m.bindings.disk.Bindings) != 0 {
				t.Fatal("provider manufactured consumer binding")
			}
			revoked := cloneResources(t, s)
			revoked.Grants[0].Enabled = false
			m.acceptResourceView(revoked, time.Now().Add(time.Minute))
			if _, _, err = m.meshRequest(c); err == nil {
				t.Fatal("revoked grant retained kernel scope")
			}
			m.acceptResourceView(s, time.Now().Add(time.Minute))
			if who == "provider" {
				m.peering.services[0].Enabled = false
			} else {
				m.bindings.disk.Bindings[0].Enabled = false
			}
			if _, _, err = m.meshRequest(c); err == nil {
				t.Fatal("disabled local intent retained kernel scope")
			}
		})
	}
}
