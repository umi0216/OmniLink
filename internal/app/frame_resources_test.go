package app

import (
	"encoding/json"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"testing"
	"time"
)

func TestFrameAuthorityOwnershipAndTombstones(t *testing.T) {
	g, auth, pool := poolFixture(t)
	post := func(path string, body any, out any) {
		t.Helper()
		r := call(g.ConsoleHandler(), "POST", path, body, auth)
		if r.Code != 200 {
			t.Fatal(path, r.Code, r.Body.String())
		}
		if out != nil {
			if e := json.Unmarshal(r.Body.Bytes(), out); e != nil {
				t.Fatal(e)
			}
		}
	}
	post("/api/resources/frames/activate", map[string]bool{}, nil)
	var domain model.BridgeDomain
	request := bridgeDomainRequest{ID: security.RandomID(), Name: "Private Ethernet", RoutingDomain: "mesh", VNI: 42}
	post("/api/resources/frames/domains", request, &domain)
	var again model.BridgeDomain
	post("/api/resources/frames/domains", request, &again)
	if model.Digest(domain) != model.Digest(again) {
		t.Fatal("idempotence")
	}
	var address model.AddressAllocation
	post("/api/resources/addresses/automatic", automaticAddressRequest{ID: security.RandomID(), Pool: pool.Ref, Owner: "consumer", Count: 1, ExpiresAt: time.Now().Add(time.Hour)}, &address)
	mac := macRequest{ID: security.RandomID(), Domain: domain.Ref, Owner: "consumer", MAC: "02:00:00:00:00:01", IPs: model.SourceAuthorization{RoutingDomain: "mesh", Allocations: []model.ResourceRef{address.Ref}, Prefixes: address.Prefixes}, ExpiresAt: address.ExpiresAt}
	var allocation model.MACAllocation
	post("/api/resources/frames/macs", mac, &allocation)
	before := g.store.snapshot().Resources
	view := resourceViewFor(before, "consumer")
	if view.validate() != nil || len(view.MACs) != 1 || len(view.BridgeDomains) != 1 {
		t.Fatal("authorized view incomplete")
	}
	other := resourceViewFor(before, "other")
	if len(other.MACs) != 0 || len(other.BridgeDomains) != 0 {
		t.Fatal("foreign topology exposed")
	}
	for label, change := range map[string]func(*resourceState){
		"domain-delete": func(s *resourceState) { s.BridgeDomains = nil }, "domain-vni": func(s *resourceState) { s.BridgeDomains[0].VNI++ }, "mac-delete": func(s *resourceState) { s.MACs = nil }, "mac-owner": func(s *resourceState) { s.MACs[0].Owner = "other" }, "mac-ip": func(s *resourceState) { s.MACs[0].IPs.Prefixes = []string{"10.90.0.0/24"} }, "old-schema": func(s *resourceState) { s.Schema = 5 },
	} {
		next := cloneResources(t, before)
		change(next)
		if resourceTransition(before, next) == nil {
			t.Fatal(label)
		}
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/frames/macs/"+allocation.Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	mac.ID = security.RandomID()
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/frames/macs", mac, auth); r.Code != 409 {
		t.Fatal("revoked MAC reused", r.Code)
	}
	mac.MAC = "02:00:00:00:00:02"
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/frames/macs", mac, auth); r.Code != 409 {
		t.Fatal("revoked MAC IP ownership reused", r.Code)
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/addresses/"+address.Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal("address revoke invalidated immutable frame record", r.Body.String())
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/frames/domains/"+domain.Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	next := cloneResources(t, g.store.snapshot().Resources)
	next.MACs[0].Enabled = true
	if resourceTransition(g.store.snapshot().Resources, next) == nil {
		t.Fatal("MAC reactivated")
	}
}
func TestFrameActivationRejectsOldAuthorityReader(t *testing.T) {
	_, gs, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"b": 5})
	g := gs[0]
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	before := model.Digest(g.store.snapshot().Resources)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/frames/activate", map[string]bool{}, auth)
	if r.Code != 409 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("old reader silently lost frame authority", r.Code, r.Body.String())
	}
}

func TestFrameServiceUsesGenericGrantBindingAndExactAuthority(t *testing.T) {
	g, auth, pool := poolFixture(t)
	if e := g.store.update(func(d *DiskState) error { d.Nodes = append(d.Nodes, EnrolledNode{ID: "provider"}); return nil }); e != nil {
		t.Fatal(e)
	}
	post := func(path string, in, out any) {
		t.Helper()
		r := call(g.ConsoleHandler(), "POST", path, in, auth)
		if r.Code != 200 {
			t.Fatal(path, r.Body.String())
		}
		if out != nil {
			if e := json.Unmarshal(r.Body.Bytes(), out); e != nil {
				t.Fatal(e)
			}
		}
	}
	post("/api/resources/frames/activate", map[string]bool{}, nil)
	var domain model.BridgeDomain
	post("/api/resources/frames/domains", bridgeDomainRequest{ID: security.RandomID(), Name: "test", RoutingDomain: "mesh", VNI: 99}, &domain)
	macs := map[string]model.MACAllocation{}
	for i, owner := range []string{"provider", "consumer"} {
		var a model.AddressAllocation
		post("/api/resources/addresses/automatic", automaticAddressRequest{ID: security.RandomID(), Pool: pool.Ref, Owner: owner, Count: 1, ExpiresAt: time.Now().Add(time.Hour)}, &a)
		var m model.MACAllocation
		post("/api/resources/frames/macs", macRequest{ID: security.RandomID(), Domain: domain.Ref, Owner: owner, MAC: []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}[i], IPs: model.SourceAuthorization{RoutingDomain: "mesh", Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, ExpiresAt: a.ExpiresAt}, &m)
		macs[owner] = m
	}
	local := model.Service{ID: "private-frame", Kind: "frame", Name: "Ethernet", Enabled: true, Frame: &model.FramePolicy{Targets: model.FrameAuthorization{Domain: domain.Ref, Allocations: []model.ResourceRef{macs["provider"].Ref}}, Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Ports: model.PortSet{All: true}, BroadcastPPS: 10}}
	def, e := publishedDefinition(pool.Ref.Network, "provider", local)
	if e != nil {
		t.Fatal(e)
	}
	if e := g.store.update(func(d *DiskState) error {
		d.Resources.Services = append(d.Resources.Services, publishedService{Definition: def, Local: local})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	in := grantRequest{ID: security.RandomID(), Service: def.Ref, Consumer: "consumer", FrameSources: &model.FrameAuthorization{Domain: domain.Ref, Allocations: []model.ResourceRef{macs["consumer"].Ref}}}
	var grant model.AccessGrant
	post("/api/resources/grants", in, &grant)
	if grant.Schema != 3 || grant.Limits.ByPayload[model.Frame] < 1 || grant.Sources != nil {
		t.Fatal("frame collapsed into packet grant")
	}
	b := model.AccessBinding{Schema: 1, Ref: model.ResourceRef{Network: pool.Ref.Network, ID: security.RandomID(), Revision: security.RandomID()}, Grant: grant.Ref, Consumer: "consumer", Name: "Ethernet", Enabled: true, Profile: "omnilink-frame-vxlan-quic-v1", PathPolicy: "https", Access: model.AccessSpec{Mode: "frame", Protocol: "ethernet", Networks: []string{"tcp", "udp"}, Families: []string{"ipv4", "ipv6"}}}
	state := g.store.snapshot().Resources
	p, e := resourceRule(state, b)
	if e != nil {
		t.Fatal(e)
	}
	if p.Execution.Pipeline.Input != model.Frame || p.Execution.Pipeline.Carrier != model.Frame || len(p.Execution.Pipeline.Adapters) != 0 || p.Sources != nil || p.Targets != nil {
		t.Fatal("not independent native Frame execution")
	}
	digest := executionDigest(state.Network, p)
	raw, _ := json.Marshal(p)
	var forged PeerRule
	json.Unmarshal(raw, &forged)
	forged.FrameSources.Sources[0].Allocation.MAC = "02:00:00:00:00:03"
	if validateExecution(forged) == nil || executionDigest(state.Network, forged) == digest {
		t.Fatal("forged MAC policy accepted")
	}
	for _, node := range []string{"consumer", "provider"} {
		view := resourceViewFor(state, node)
		if view.validate() != nil || len(view.MACs) != 2 || len(view.BridgeDomains) != 1 {
			t.Fatal("frame grant view lost ownership dependencies")
		}
	}
	in.ID = security.RandomID()
	in.FrameSources.Allocations = []model.ResourceRef{macs["provider"].Ref}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/grants", in, auth); r.Code != 409 {
		t.Fatal("foreign MAC granted")
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/frames/macs/"+macs["consumer"].Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if _, e := resourceRule(g.store.snapshot().Resources, b); e == nil {
		t.Fatal("revoked ownership still executable")
	}
}
