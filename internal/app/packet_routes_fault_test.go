package app

import (
	"stunturn/internal/authorization"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func TestPacketRoutesActivationRejectsOldReader(t *testing.T) {
	_, gs, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"b": 11})
	g := gs[0]
	g.config.ResourceContracts = true
	c, csrf := login(t, g)
	auth := map[string]string{"Cookie": c, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	before := model.Digest(g.store.snapshot().Resources)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/packet-routes/activate", map[string]bool{}, auth)
	if r.Code != 409 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("unsafe transit activation", r.Code, r.Body.String())
	}
}
func TestPacketRoutesLeaderChangeQuorumLossAndExpiry(t *testing.T) {
	ctx, gs, _, stop := replicatedCoordinators(t)
	s, b := nativeFixture(t, "authority-fault-network")
	s.Schema = 12
	s.Grants[0].PacketPaths = [][]string{{"consumer", "router", "provider"}}
	b.Access.PacketRoute = model.Digest(s.Grants[0].PacketPaths[0])
	b.Profile = connectivity.NativeWireGuardProfile
	b.Access.Adapters = nil
	s.Addresses = append(s.Addresses, testSourceAllocation(s.Network, "router", "10.247.0.3/32", "fd42:247::3/128"))
	if e := gs[0].store.update(func(d *DiskState) error { d.Resources = s; return nil }); e != nil {
		t.Fatal(e)
	}
	rules, e := packetRouteRules(s, b)
	if e != nil {
		t.Fatal(e)
	}
	until := gs[0].plane.until()
	var guards []*packet.NativeGuard
	for _, id := range []string{"consumer", "router", "provider"} {
		m := managerFixture(t)
		m.identity.NodeID = id
		m.bindings.disk.Consumer = id
		m.bindings.disk.Network = s.Network
		if id == "consumer" {
			m.bindings.disk.Bindings = []model.AccessBinding{b}
		}
		if id == "provider" {
			m.peering.services = []model.Service{s.Services[0].Local}
		}
		for _, a := range s.Addresses {
			if a.Owner == id {
				m.native.Config = meshConfig{Enabled: true, Transit: id == "router", Network: s.Network, Ownership: model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, Addresses: a.Prefixes, Interface: "ol-mesh", Table: 24500, Profile: b.Profile, Path: "https", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
			}
		}
		m.acceptResourceView(resourceViewFor(s, id), until)
		m.peering.leaseMode = true
		for _, p := range rules {
			if p.Consumer != id && p.Provider != id {
				continue
			}
			m.peering.rules[p.ID] = p
			lease := &authorization.Lease{}
			now := time.Now()
			if e = lease.Confirm(1, now, until, now, time.Minute); e != nil {
				t.Fatal(e)
			}
			m.peering.leases[p.ID] = lease
			guards = append(guards, m.nativeGuard(p))
		}
	}
	check := func(port uint16) {
		t.Helper()
		for i, g := range guards {
			if !g.Allow(nativeFaultUDP("10.247.0.2", "10.247.0.1", port, 8080), true) || !g.Allow(nativeFaultUDP("10.247.0.1", "10.247.0.2", 8080, port), false) {
				t.Fatal("valid transit denied", i)
			}
		}
	}
	check(42000)
	if e = gs[0].plane.transfer(ctx, "c"); e != nil {
		t.Fatal(e)
	}
	check(42000)
	stop(1)
	stop(2)
	for end := time.Now().Add(8 * time.Second); gs[0].cluster.Quorum() == nil && time.Now().Before(end); {
		time.Sleep(25 * time.Millisecond)
	}
	if gs[0].store.update(func(d *DiskState) error { d.Resources.Grants[0].Enabled = false; return nil }) == nil {
		t.Fatal("minority authority write accepted")
	}
	check(42000)
	check(42001) // established and fresh flow through the same cached grant
	time.Sleep(max(0, time.Until(until)) + 20*time.Millisecond)
	for i, g := range guards {
		if g.Allow(nativeFaultUDP("10.247.0.2", "10.247.0.1", 42000, 8080), true) || g.Allow(nativeFaultUDP("10.247.0.1", "10.247.0.2", 8080, 42000), false) {
			t.Fatal("expired transit authorization accepted", i)
		}
	}
}
