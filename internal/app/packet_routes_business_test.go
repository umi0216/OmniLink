package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"stunturn/internal/connectivity"
	"stunturn/internal/mesh"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func TestPacketRouteWireGuardSignalingBusinessAndRevocation(t *testing.T) {
	testPacketRouteBusiness(t, false)
}
func TestPacketRouteQUICMultipleHopsAndRevocation(t *testing.T) { testPacketRouteBusiness(t, true) }
func testPacketRouteBusiness(t *testing.T, longer bool) {
	s, b := packetRouteFixture(t)
	if longer {
		s.Grants[0].PacketPaths[0] = []string{"consumer", "router", "router2", "provider"}
		b.Access.PacketRoute = model.Digest(s.Grants[0].PacketPaths[0])
		b.Profile = connectivity.NativeQUICProfile
		s.Addresses = append(s.Addresses, testSourceAllocation(s.Network, "router2", "10.247.0.4/32", "fd42:247::4/128"))
	}
	path := s.Grants[0].PacketPaths[0]
	s.Addresses = append(s.Addresses, testSourceAllocation(s.Network, "router", "10.247.0.3/32", "fd42:247::3/128"))
	rules, e := packetRouteRules(s, b)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	nodes := map[string]*ClientManager{}
	hosts := map[string]net.Conn{}
	routerDone := make(chan error, 2)
	for _, id := range path {
		m := managerFixture(t)
		nodes[id] = m
		m.identity.NodeID = id
		m.config.NetworkSocket = "/test/unused"
		m.bindings.disk.Network = s.Network
		m.bindings.disk.Consumer = id
		if id == "consumer" {
			m.bindings.disk.Bindings = []model.AccessBinding{b}
		}
		if id == "provider" {
			m.peering.services = []model.Service{s.Services[0].Local}
		}
		var a model.AddressAllocation
		for _, allocation := range s.Addresses {
			if allocation.Owner == id {
				a = allocation
			}
		}
		m.native.Config = meshConfig{Enabled: true, Transit: id != "consumer" && id != "provider", Network: s.Network, Ownership: model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, Addresses: a.Prefixes, Interface: "ol-mesh", Table: 24500, Profile: b.Profile, Path: b.PathPolicy, Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
		m.acceptResourceView(resourceViewFor(s, id), time.Now().Add(time.Minute))
		for _, p := range rules {
			if p.Consumer == id || p.Provider == id {
				m.peering.rules[p.ID] = p
			}
		}
		if id == "consumer" || id == "provider" {
			host, device := net.Pipe()
			hosts[id] = host
			m.native.router = mesh.New(packet.NewStream(device))
			go func() { routerDone <- m.native.router.Run(ctx) }()
		}
	}
	defer func() {
		cancel()
		for _, c := range hosts {
			c.Close()
		}
		for _, id := range []string{"consumer", "provider"} {
			nodes[id].native.router.Close()
		}
		for range 2 {
			<-routerDone
		}
	}()
	gateway, server := enrollmentFixture(t)
	gateway.config.ResourceContracts = true
	if e = gateway.store.update(func(d *DiskState) error {
		d.Resources = s
		for id := range nodes {
			d.Nodes = append(d.Nodes, EnrolledNode{ID: id, Token: id + "-token"})
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	gateway.peering.mu.Lock()
	for id, m := range nodes {
		gateway.peering.catalog[id] = m.peerReport()
		gateway.peering.seen[id] = time.Now()
	}
	gateway.peering.mu.Unlock()
	if got := gateway.runtimePeerRules(); len(got) != len(rules) {
		t.Fatalf("route not assigned: %d", len(got))
	}
	// No node can turn a permitted prefix into unauthorized transit by deleting
	// its local opt-in; the coordinator withdraws the entire path projection.
	nodes["router"].native.Config.Transit = false
	gateway.peering.mu.Lock()
	gateway.peering.catalog["router"] = nodes["router"].peerReport()
	gateway.peering.mu.Unlock()
	if len(gateway.runtimePeerRules()) != 0 {
		t.Fatal("missing local transit opt-in ignored")
	}
	nodes["router"].native.Config.Transit = true
	gateway.peering.mu.Lock()
	gateway.peering.catalog["router"] = nodes["router"].peerReport()
	gateway.peering.mu.Unlock()
	done := make(chan error, 2*len(rules))
	joined := 0
	for _, p := range rules {
		for _, id := range []string{p.Consumer, p.Provider} {
			m := nodes[id]
			state := m.snapshot()
			state.GatewayURL = server.URL
			headers := http.Header{"X-Node-Id": []string{id}, "Authorization": []string{"Bearer " + id + "-token"}}
			go func() { done <- m.servePeer(ctx, state, server.Client(), headers, p, "", false) }()
		}
	}
	defer func() {
		cancel()
		for joined < 2*len(rules) {
			<-done
			joined++
		}
	}()
	for until := time.Now().Add(20 * time.Second); nodes["consumer"].native.router.Links() != 1 || nodes["provider"].native.router.Links() != 1 || !nodes["router"].native.transitHub().Ready(packetRouteKey(rules[0])); {
		select {
		case err := <-done:
			joined++
			t.Fatal("route session ended", err)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("route did not connect")
		}
		time.Sleep(20 * time.Millisecond)
	}
	transfer := func(from, to string, p []byte) {
		t.Helper()
		hosts[from].SetWriteDeadline(time.Now().Add(3 * time.Second))
		hosts[to].SetReadDeadline(time.Now().Add(3 * time.Second))
		if e := packet.Write(hosts[from], p); e != nil {
			t.Fatal(e)
		}
		got, e := packet.Read(hosts[to])
		want := bytes.Clone(p)
		for range len(path) - 2 {
			want = routeHopPacket(want)
		}
		if e != nil || !bytes.Equal(got, want) {
			t.Fatal("route changed endpoints or payload", e)
		}
	}
	for _, pair := range [][2]string{{"10.247.0.2", "10.247.0.1"}, {"fd42:247::2", "fd42:247::1"}} {
		transfer("consumer", "provider", frameTestUDP(pair[0], pair[1], 42000, 8080))
		transfer("provider", "consumer", frameTestUDP(pair[1], pair[0], 8080, 42000))
	}
	stats := nodes["router"].native.transitHub().Snapshot(packetRouteKey(rules[0]))
	if stats.Forwarded < 4 {
		t.Fatal("transit counters", stats)
	}
	// TTL is not replenished when crossing a virtual network hop.
	expired := nativeFaultUDP("10.247.0.2", "10.247.0.1", 42001, 8080)
	expired[8] = 2
	expired = routeHopPacket(expired)
	hosts["consumer"].SetWriteDeadline(time.Now().Add(time.Second))
	packet.Write(hosts["consumer"], expired)
	for until := time.Now().Add(time.Second); nodes["router"].native.transitHub().Snapshot(packetRouteKey(rules[0])).TTLExpired == 0; {
		if time.Now().After(until) {
			t.Fatal("TTL not enforced")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Grants[0].Enabled = false
	for id, m := range nodes {
		m.acceptResourceView(resourceViewFor(s, id), time.Now().Add(time.Minute))
	}
	for joined < 2*len(rules) {
		select {
		case <-done:
			joined++
		case <-time.After(3 * time.Second):
			t.Fatal("revocation did not close all route segments")
		}
	}
	if nodes["consumer"].native.router.Links() != 0 || nodes["provider"].native.router.Links() != 0 || nodes["router"].native.transitHub().Ready(packetRouteKey(rules[0])) {
		t.Fatal("revoked route remained attached")
	}
}
func routeHopPacket(p []byte) []byte {
	b := bytes.Clone(p)
	if b[0]>>4 == 6 {
		b[7]--
		return b
	}
	b[8]--
	b[10], b[11] = 0, 0
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	return b
}
