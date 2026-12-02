package app

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/mesh"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
)

// Both encrypted business paths are established before failure. The second UDP
// request must traverse the already-live QUIC path with the same source identity.
func TestMeshLiveWireGuardFailureUsesWarmQUICWithoutNewGrant(t *testing.T) {
	s, base := nativeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var bindings []model.AccessBinding
	var rules []PeerRule
	for _, profile := range []string{connectivity.NativeWireGuardProfile, connectivity.NativeQUICProfile} {
		b := base
		b.Profile = profile
		b.Access.Adapters = nil
		b.Ref.ID = resourceRefID(s.Network, "test-multipath", profile)
		b.Ref.Revision = model.Digest([]any{b.Grant, profile})
		p, err := resourceRule(s, b)
		if err != nil {
			t.Fatal(err)
		}
		bindings = append(bindings, b)
		rules = append(rules, p)
	}
	var managers []*ClientManager
	var hosts []net.Conn
	routerDone := make(chan error, 2)
	for i, who := range []string{"provider", "consumer"} {
		m := managerFixture(t)
		m.identity.NodeID = who
		m.config.NetworkSocket = "/unused/test-network.sock"
		m.bindings.disk.Network = s.Network
		m.bindings.disk.Consumer = who
		m.acceptResourceView(s, time.Now().Add(time.Minute))
		if who == "consumer" {
			m.bindings.disk.Bindings = bindings
		} else {
			m.peering.services = []model.Service{s.Services[0].Local}
		}
		a := s.Addresses[i]
		m.native.Config = meshConfig{Enabled: true, Network: s.Network, Ownership: model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, Addresses: a.Prefixes, Interface: "ol-mesh", Table: 24500, Profile: connectivity.NativeWireGuardProfile, Path: "direct", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
		for _, p := range rules {
			m.peering.rules[p.ID] = p
		}
		host, dev := net.Pipe()
		r := mesh.New(packet.NewStream(dev))
		m.native.router = r
		peer := "provider"
		if who == "provider" {
			peer = "consumer"
		}
		if err := r.SetPreferences([]mesh.Preference{{Node: peer, Profile: connectivity.NativeWireGuardProfile, Metric: 10}, {Node: peer, Profile: connectivity.NativeQUICProfile, Metric: 20}}); err != nil {
			t.Fatal(err)
		}
		managers = append(managers, m)
		hosts = append(hosts, host)
		go func() { routerDone <- r.Run(ctx) }()
	}
	defer func() {
		cancel()
		for _, h := range hosts {
			h.Close()
		}
		for _, m := range managers {
			m.native.router.Close()
		}
		for range 2 {
			<-routerDone
		}
	}()
	done := make(chan error, 4)
	started := 0
	var carriers []net.PacketConn
	defer func() {
		cancel()
		for _, c := range carriers {
			c.Close()
		}
		for range started {
			<-done
		}
	}()
	for index, p := range rules {
		a, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		b, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			a.Close()
			t.Fatal(err)
		}
		carriers = append(carriers, a, b)
		ka, _ := connectivity.NewKey()
		kb, _ := connectivity.NewKey()
		qa, _ := connectivity.NewQUICKey()
		qb, _ := connectivity.NewQUICKey()
		for side, c := range []*nativeTestDatagrams{{a, b.LocalAddr()}, {b, a.LocalAddr()}} {
			started++
			go func() {
				attempt := withRouteHealth(ctx, p)
				setup, stop := context.WithTimeout(attempt, 20*time.Second)
				defer stop()
				observe := func() *connectivity.Path { return &connectivity.Path{Kind: "direct", Carrier: "UDP"} }
				if index == 0 {
					key, remote := ka, kb.Public()
					if side == 1 {
						key, remote = kb, ka.Public()
					}
					done <- managers[side].serveNativeWireGuard(attempt, setup, stop, p, side == 0, c, key, remote, observe)
				} else {
					key, remote := qa, qb.Public()
					if side == 1 {
						key, remote = qb, qa.Public()
					}
					done <- managers[side].serveNativeQUIC(attempt, setup, stop, p, side == 0, c, key, remote, observe)
				}
			}()
		}
	}
	wait := func(count int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for managers[0].native.router.Links() != count || managers[1].native.router.Links() != count {
			if time.Now().After(deadline) {
				t.Fatal("live path count", count, managers[0].native.router.Routes(), managers[1].native.router.Routes())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(2)
	echo := func(port uint16) {
		t.Helper()
		request := nativeFaultUDP("10.247.0.2", "10.247.0.1", port, 8080)
		reply := nativeFaultUDP("10.247.0.1", "10.247.0.2", 8080, port)
		for _, flow := range []struct {
			from, to int
			b        []byte
		}{{1, 0, request}, {0, 1, reply}} {
			hosts[flow.from].SetWriteDeadline(time.Now().Add(3 * time.Second))
			hosts[flow.to].SetReadDeadline(time.Now().Add(3 * time.Second))
			if err := packet.Write(hosts[flow.from], flow.b); err != nil {
				t.Fatal(err)
			}
			got, err := packet.Read(hosts[flow.to])
			if err != nil || !bytes.Equal(got, flow.b) {
				t.Fatal("business packet lost or rewritten", err)
			}
		}
	}
	echo(42001)
	for _, m := range managers {
		if routes := m.native.router.Routes(); len(routes) == 0 || routes[0].Profile != connectivity.NativeWireGuardProfile || routes[0].Health.Samples == 0 {
			t.Fatal("primary not measured/preferred", routes)
		}
	}
	carriers[0].Close()
	carriers[1].Close()
	wait(1)
	echo(42002)
	for _, m := range managers {
		if routes := m.native.router.Routes(); len(routes) == 0 || routes[0].Profile != connectivity.NativeQUICProfile {
			t.Fatal("warm path not used", routes)
		}
	}
	if len(s.Grants) != 1 {
		t.Fatal("failover created authority")
	}
	revoked := cloneResources(t, s)
	revoked.Grants[0].Enabled = false
	for _, m := range managers {
		m.acceptResourceView(revoked, time.Now().Add(time.Minute))
	}
	wait(0)
}
