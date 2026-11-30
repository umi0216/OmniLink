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
