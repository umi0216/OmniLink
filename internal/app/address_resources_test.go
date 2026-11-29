package app

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/security"
)

func testSourceAllocation(network, owner string, prefixes ...string) model.AddressAllocation {
	return model.AddressAllocation{Schema: 1, Ref: model.ResourceRef{Network: network, ID: security.RandomID(), Revision: security.RandomID()}, RoutingDomain: "mesh", Owner: owner, Generation: 1, Enabled: true, Prefixes: prefixes, ExpiresAt: time.Now().Add(time.Hour)}
}
func testGrantSources(s *resourceState, g *model.AccessGrant, prefixes ...string) {
	a := testSourceAllocation(s.Network, g.Consumer, prefixes...)
	s.Schema = 2
	s.Addresses = append(s.Addresses, a)
	g.Schema = 2
	g.Sources = &model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: prefixes}
}
func TestAddressAuthorityOwnershipRevocationAndFencedReuse(t *testing.T) {
	s, b := resourceFixture(t)
	testGrantSources(s, &s.Grants[0], "10.40.0.0/24", "10.42.0.7/32")
	b.Access = model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: b.Access.Listen, Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{"ipv4-tcp-to-target-stream-v2"}}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	rule, err := resourceRule(s, b)
	if err != nil || rule.Sources == nil || len(rule.Sources.Prefixes) != 2 {
		t.Fatal(rule, err)
	}
	if err := validateExecution(rule); err != nil {
		t.Fatal(err)
	}
	tampered := rule
	copyPolicy := *rule.Sources
	copyPolicy.Prefixes = []string{"10.0.0.0/8"}
	tampered.Sources = &copyPolicy
	if validateExecution(tampered) == nil || executionDigest(s.Network, rule) == executionDigest(s.Network, tampered) {
		t.Fatal("source policy not bound to session")
	}
	for _, node := range []string{"consumer", "provider"} {
		view := resourceViewFor(s, node)
		if view.validate() != nil || len(view.Addresses) != 1 {
			t.Fatal("filtered address view invalid", node)
		}
	}
	for name, mutate := range map[string]func(*resourceState){
		"owner":     func(x *resourceState) { x.Addresses[0].Owner = "foreign" },
		"prefix":    func(x *resourceState) { x.Addresses[0].Prefixes = []string{"10.0.0.0/8"} },
		"epoch":     func(x *resourceState) { x.Addresses[0].Generation++ },
		"remove":    func(x *resourceState) { x.Addresses = nil },
		"downgrade": func(x *resourceState) { x.Schema = 1 },
	} {
		x := cloneResources(t, s)
		mutate(x)
		if resourceTransition(s, x) == nil {
			t.Fatal("allowed mutation", name)
		}
	}
	revoked := cloneResources(t, s)
	revoked.Addresses[0].Enabled = false
	if err := resourceTransition(s, revoked); err != nil {
		t.Fatal(err)
	}
	if _, err := resourceRule(revoked, b); err == nil {
		t.Fatal("revoked source still executable")
	}
	if resourceTransition(revoked, s) == nil {
		t.Fatal("revocation reversed")
	}
	reuse := cloneResources(t, revoked)
	a := reuse.Addresses[0]
	a.Ref.ID = security.RandomID()
	a.Ref.Revision = security.RandomID()
	a.Owner = "next"
	a.Enabled = true
	reuse.Addresses = append(reuse.Addresses, a)
	if reuse.validate() == nil {
		t.Fatal("revoked prefix reused before fencing")
	}
	expired := cloneResources(t, s)
	expired.Addresses[0].ExpiresAt = time.Now().Add(-time.Second)
	if _, err := resourceRule(expired, b); err == nil {
		t.Fatal("expired source executable")
	}
	old := cloneResources(t, s)
	old.Grants[0].Sources = nil
	old.Grants[0].Schema = 1
	if _, err := resourceRule(old, b); err == nil {
		t.Fatal("old packet grant silently upgraded")
	}
}
func TestAddressResourceAPIRequiresAuthorityAndIdempotence(t *testing.T) {
	g := newTestGateway(t)
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "test-network")
	if err := g.store.update(func(d *DiskState) error { d.Nodes = append(d.Nodes, EnrolledNode{ID: "consumer"}); return nil }); err != nil {
		t.Fatal(err)
	}
	request := addressRequest{ID: security.RandomID(), Owner: "consumer", RoutingDomain: "mesh", Prefixes: []string{"10.40.0.0/24"}, ExpiresAt: time.Now().Add(time.Hour)}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", request, auth); r.Code != 409 {
		t.Fatal("schema 1 accepted address", r.Code)
	}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", request, nil); r.Code == 200 {
		t.Fatal("unauthenticated allocation")
	}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", request, map[string]string{"Cookie": cookie}); r.Code == 200 {
		t.Fatal("missing CSRF")
	}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", request, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var a model.AddressAllocation
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	retry := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", request, auth)
	if retry.Code != 200 || retry.Body.String() != r.Body.String() {
		t.Fatal("allocation retry")
	}
	request.Prefixes = []string{"10.41.0.0/24"}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", request, auth); r.Code != 409 {
		t.Fatal("request ID reused")
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/addresses/"+a.Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	request.ID = security.RandomID()
	request.Prefixes = a.Prefixes
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", request, auth); r.Code != 409 {
		t.Fatal("tombstone ownership lost")
	}
}

func TestAddressSchemaActivationRequiresEveryAuthorityReader(t *testing.T) {
	_, gateways, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"b": 1})
	g := gateways[0]
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	before := model.Digest(g.store.snapshot().Resources)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/activate", map[string]bool{}, auth)
	if r.Code != 409 {
		t.Fatal("old reader accepted schema 2", r.Code, r.Body.String())
	}
	if model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("failed activation changed authority")
	}
}

func TestPublishedAddressRevocationStopsPacketsButNotIndependentProxy(t *testing.T) {
	f := newPathFaultFixture(t, false)
	proxy := f.bind(t, "https", false)
	packets := f.bind(t, "https", true)
	f.ready(t, proxy, packets)
	c := accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	defer c.Close()
	accessTestEcho(t, c, "before-revocation")
	faultPacketEcho(t, f.ctx, packets, "authorized-source")
	allocation := f.grant.Sources.Allocations[0]
	if r := call(f.gateway.ConsoleHandler(), "DELETE", "/api/resources/addresses/"+allocation.ID, nil, f.admin); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	faultEventually(t, 12*time.Second, func() bool { d, _ := f.status(packets); return d.Code == "access_rejected" })
	before := f.dials.Load()
	denied, err := net.DialTimeout("tcp", packets.Access.Listen, time.Second)
	if err == nil {
		denied.SetDeadline(time.Now().Add(time.Second))
		denied.Write([]byte{0, 20, 0x45})
		var one [1]byte
		denied.Read(one[:])
		denied.Close()
	}
	if f.dials.Load() != before {
		t.Fatal("revoked source opened target")
	}
	accessTestEcho(t, c, "proxy-independent")
	fresh := accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	defer fresh.Close()
	accessTestEcho(t, fresh, "proxy-new")
}
