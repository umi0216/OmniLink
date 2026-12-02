package app

import (
	"encoding/json"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"testing"
	"time"
)

func packetRouteFixture(t *testing.T) (*resourceState, model.AccessBinding) {
	s, b := nativeFixture(t)
	s.Schema = 12
	s.Grants[0].PacketPaths = [][]string{{"consumer", "router", "provider"}}
	b.Profile = connectivity.NativeWireGuardProfile
	b.Access.Adapters = nil
	b.Access.PacketRoute = model.Digest(s.Grants[0].PacketPaths[0])
	return s, b
}
func TestPacketRouteCompilationKeepsOriginalOwnership(t *testing.T) {
	s, b := packetRouteFixture(t)
	rules, e := packetRouteRules(s, b)
	if e != nil || len(rules) != 2 {
		t.Fatal(e, len(rules))
	}
	for i, p := range rules {
		if p.Transit.Index != i || p.ResourceGrant.Consumer != "consumer" || p.ResourceGrant.Provider != "provider" || p.Sources.Owner != "consumer" || p.Targets.Owner != "provider" {
			t.Fatal("transit claimed endpoint ownership", p)
		}
		if e := validateExecution(p); e != nil {
			t.Fatal(e)
		}
	}
	if rules[0].Provider != "router" || rules[1].Consumer != "router" || rules[0].ID == rules[1].ID {
		t.Fatal("segment identity")
	}
	view := resourceViewFor(s, "router")
	if len(view.Grants) != 1 || len(view.Services) != 1 || len(view.Addresses) != 2 {
		t.Fatal("transit view omitted authority")
	}
	if e = view.validate(); e != nil {
		t.Fatal(e)
	}
	if len(resourceViewFor(s, "outsider").Grants) != 0 {
		t.Fatal("route disclosed to outsider")
	}
	for _, mutate := range []func(*PeerRule){func(p *PeerRule) { p.Provider = "other" }, func(p *PeerRule) { p.Revision = "wrong" }, func(p *PeerRule) { p.Transit.Index = 2 }, func(p *PeerRule) { p.Access.PacketRoute = model.Digest([]string{"consumer", "other", "provider"}) }} {
		rules, _ = packetRouteRules(s, b)
		p := rules[0]
		mutate(&p)
		if validateExecution(p) == nil {
			t.Fatal("forged segment accepted")
		}
	}
}
func TestPacketRoutesFollowRevocationExpiryAndImmutableAuthority(t *testing.T) {
	s, b := packetRouteFixture(t)
	raw, _ := json.Marshal(s)
	before := &resourceState{}
	json.Unmarshal(raw, before)
	s.Grants[0].PacketPaths[0][1] = "other"
	if resourceTransition(before, s) == nil {
		t.Fatal("route authorization changed in place")
	}
	s, b = packetRouteFixture(t)
	s.Grants[0].Enabled = false
	if _, e := packetRouteRules(s, b); e == nil {
		t.Fatal("revoked route accepted")
	}
	s, b = packetRouteFixture(t)
	s.Addresses[0].ExpiresAt = time.Now().Add(-time.Second)
	if _, e := packetRouteRules(s, b); e == nil {
		t.Fatal("expired ownership accepted")
	}
	s, b = packetRouteFixture(t)
	s.Schema = 11
	if _, e := packetRouteRules(s, b); e == nil {
		t.Fatal("old schema accepted route")
	}
}
