package app

import (
	"context"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/transport/pathquality"
)

func TestMeshWarmStandbysReuseGrantAndWithdrawAsOneIntent(t *testing.T) {
	s, b := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	c := meshConfig{Enabled: true, AutoConnect: true, Network: s.Network, Ownership: *s.Grants[0].Sources, Addresses: s.Addresses[1].Prefixes, Interface: "ol-mesh", Table: 24500, Path: "auto", Profile: connectivity.NativeWireGuardProfile, Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}, Standbys: []meshStandby{{Profile: connectivity.NativeQUICProfile, Path: "auto"}, {Profile: connectivity.NativeWireGuardProfile, Path: "https"}}}
	if err := validateMeshConfig(c, s, "consumer", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := m.meshBindings(c); err != nil {
		t.Fatal(err)
	}
	if len(m.bindings.disk.Bindings) != 3 || len(s.Grants) != 1 {
		t.Fatal("standbys duplicated authority or disappeared")
	}
	ids := map[string]bool{}
	for _, binding := range m.bindings.disk.Bindings {
		if binding.Grant != b.Grant || ids[binding.Ref.ID] || managedNetworkBinding(binding, "consumer") == "" {
			t.Fatal("unmanaged or altered grant", binding)
		}
		ids[binding.Ref.ID] = true
		p, err := resourceRule(s, binding)
		if err != nil || p.Sources.Owner != "consumer" || p.Targets.Owner != "provider" {
			t.Fatal("standby lost scoped plan", err)
		}
	}
	before := model.Digest(m.bindings.disk)
	if err := m.meshBindings(c); err != nil || model.Digest(m.bindings.disk) != before {
		t.Fatal("non-idempotent reconcile", err)
	}
	bad := c
	bad.Standbys = []meshStandby{{Profile: c.Profile, Path: c.Path}}
	if m.meshBindings(bad) == nil || model.Digest(m.bindings.disk) != before {
		t.Fatal("duplicate primary standby changed intent")
	}
	c.Standbys = nil
	if err := m.meshBindings(c); err != nil || len(m.bindings.disk.Bindings) != 1 {
		t.Fatal("standby intent not removed", err)
	}
	c.Standbys = []meshStandby{{Profile: connectivity.NativeQUICProfile, Path: "auto"}}
	if err := m.meshBindings(c); err != nil {
		t.Fatal(err)
	}
	s.Grants[0].Enabled = false
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	if err := m.meshBindings(c); err != nil || len(m.bindings.disk.Bindings) != 0 {
		t.Fatal("revoked grant retained standby", err)
	}
}

func TestRouteHealthIsBoundToAttemptAndIgnoresCancellation(t *testing.T) {
	rule := PeerRule{Protocol: "route"}
	a := withRouteHealth(context.Background(), rule)
	b := withRouteHealth(context.Background(), rule)
	if routeHealth(a) == routeHealth(b) || routeHealth(a) == nil {
		t.Fatal("reused attempt observer")
	}
	if routeHealth(withRouteHealth(a, rule)) != routeHealth(a) {
		t.Fatal("child scope replaced observer")
	}
	ctx, stop := context.WithCancel(a)
	stop()
	recordRouteProbe(ctx, time.Millisecond, context.Canceled)
	if routeHealth(a).Snapshot(time.Now(), pathquality.Config{}.Normalized()).Samples != 0 {
		t.Fatal("local cancellation counted as path failure")
	}
	recordRouteProbe(a, time.Millisecond, nil)
	if routeHealth(b).Snapshot(time.Now(), pathquality.Config{}.Normalized()).Samples != 0 {
		t.Fatal("cross-session observation")
	}
}
