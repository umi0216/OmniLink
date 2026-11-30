package app

import (
	"stunturn/internal/authorization"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/transport/frame"
	"testing"
	"time"
)

func TestFrameRaftLeaderAndMajorityLossHonorCacheAndExpiry(t *testing.T) {
	ctx, gateways, _, stop := replicatedCoordinators(t)
	s, b, configs := frameFixture(t, "authority-fault-network")
	gateways[0].config.ResourceContracts = true
	if e := gateways[0].store.update(func(d *DiskState) error {
		d.Resources = s
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "provider"}, EnrolledNode{ID: "consumer"})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	p, e := resourceRule(s, b)
	if e != nil {
		t.Fatal(e)
	}
	waitFor(t, func() bool { return gateways[0].plane.until().After(time.Now().Add(25 * time.Second)) })
	until := gateways[0].plane.until()
	var managers []*ClientManager
	var guards []*frame.Guard
	for i, who := range []string{"provider", "consumer"} {
		m := managerFixture(t)
		m.identity.NodeID = who
		m.frames.configs = []frameConfig{configs[i]}
		m.bindings.disk.Network = s.Network
		m.bindings.disk.Consumer = who
		if i == 0 {
			m.peering.services = []model.Service{s.Services[0].Local}
		} else {
			m.bindings.disk.Bindings = []model.AccessBinding{b}
		}
		m.acceptResourceView(s, until)
		lease := &authorization.Lease{}
		now := time.Now()
		if e = lease.Confirm(1, now, until, now, time.Minute); e != nil {
			t.Fatal(e)
		}
		m.peering.rules[p.ID] = p
		m.peering.leaseMode = true
		m.peering.leases[p.ID] = lease
		guard, e := frame.NewGuard(*p.FrameSources, *p.FrameTargets, *p.ServicePolicy.Frame, func() error { return m.frameCurrent(p) })
		if e != nil {
			t.Fatal(e)
		}
		managers = append(managers, m)
		guards = append(guards, guard)
	}
	request := frameTestEthernet(frameTestUDP("10.247.0.2", "10.247.0.1", 42000, 8080), false)
	reply := frameTestEthernet(frameTestUDP("10.247.0.1", "10.247.0.2", 8080, 42000), true)
	check := func() {
		t.Helper()
		for i, m := range managers {
			if !guards[i].Allow(request, true) || !guards[i].Allow(reply, false) {
				t.Fatal("valid frame denied", i)
			}
			_, lease, e := m.frameRequest(configs[i])
			if e != nil || lease.After(until) || time.Until(lease) > network.MaxGuardLease {
				t.Fatal("frame kernel lease exceeds authority", e)
			}
		}
	}
	check()
	if e = gateways[0].plane.transfer(ctx, "c"); e != nil {
		t.Fatal(e)
	}
	check()
	stop(1)
	stop(2)
	for end := time.Now().Add(8 * time.Second); gateways[0].cluster.Quorum() == nil && time.Now().Before(end); {
		time.Sleep(25 * time.Millisecond)
	}
	if gateways[0].store.update(func(*DiskState) error { return nil }) == nil {
		t.Fatal("minority authority write accepted")
	}
	check()
	for _, m := range managers {
		g, e := frame.NewGuard(*p.FrameSources, *p.FrameTargets, *p.ServicePolicy.Frame, func() error { return m.frameCurrent(p) })
		if e != nil || !g.Allow(request, true) {
			t.Fatal("valid cached frame cannot establish new flow", e)
		}
	}
	time.Sleep(max(0, time.Until(until)) + 20*time.Millisecond)
	for i, m := range managers {
		if guards[i].Allow(request, true) || guards[i].Allow(reply, false) {
			t.Fatal("expired frame authorization allowed")
		}
		if _, _, e = m.frameRequest(configs[i]); e == nil {
			t.Fatal("expired frame gate renewed")
		}
	}
}
