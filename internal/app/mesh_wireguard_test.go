package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/mesh"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
)

type nativeTestDatagrams struct {
	net.PacketConn
	peer net.Addr
}

func (c *nativeTestDatagrams) Read(b []byte) (int, error)  { n, _, e := c.ReadFrom(b); return n, e }
func (c *nativeTestDatagrams) Write(b []byte) (int, error) { return c.WriteTo(b, c.peer) }

func TestNativeWireGuardProfileUsesSameAuthorityWithoutStreamAdapter(t *testing.T) {
	testNativePacketProfileUsesSameAuthorityWithoutStreamAdapter(t, connectivity.NativeWireGuardProfile)
}
func TestNativeQUICProfileUsesSameAuthorityWithoutStreamAdapter(t *testing.T) {
	testNativePacketProfileUsesSameAuthorityWithoutStreamAdapter(t, connectivity.NativeQUICProfile)
}
func testNativePacketProfileUsesSameAuthorityWithoutStreamAdapter(t *testing.T, profile string) {
	s, b := nativeFixture(t)
	b.Profile = profile
	b.Access.Adapters = nil
	p, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	if p.Execution.Support != connectivity.Native || p.Execution.Pipeline.Carrier != model.Packet || len(p.Execution.Pipeline.Adapters) != 0 || validateExecution(p) != nil {
		t.Fatal("native profile not isolated", p.Execution)
	}
	for name, change := range map[string]func(*model.AccessBinding){"stream adapter": func(v *model.AccessBinding) { v.Access.Adapters = []string{connectivity.NativePacketAdapter} }, "unknown profile": func(v *model.AccessBinding) { v.Profile = "unknown" }, "packet listener": func(v *model.AccessBinding) { v.Access.Mode = "packet-listener" }} {
		t.Run(name, func(t *testing.T) {
			v := b
			change(&v)
			if _, err := resourceRule(s, v); err == nil {
				t.Fatal("silent profile adaptation")
			}
		})
	}
	s.Grants[0].Enabled = false
	if _, err := resourceRule(s, b); err == nil {
		t.Fatal("profile bypassed grant revocation")
	}
}
func TestNativeWireGuardBusinessPacketsRevocationAndSharedRouter(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeWireGuardProfile, false)
}
func TestNativeQUICBusinessPacketsRevocationAndSharedRouter(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeQUICProfile, false)
}
func TestNativeQUICSignalingBusinessAndRevocation(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeQUICProfile, true)
}
func testNativePacketBusinessPacketsRevocationAndSharedRouter(t *testing.T, profile string, signaling bool, feedback ...bool) {
	s, b := nativeFixture(t)
	if len(feedback) > 0 && feedback[0] {
		b.Access.PacketFeatures = []string{connectivity.EndpointICMPFeedback}
	}
	if len(feedback) > 1 && feedback[1] {
		b.Access.PacketFeatures = append(b.Access.PacketFeatures, connectivity.IPv6BoundedOptions)
	}
	if len(feedback) > 2 && feedback[2] {
		b.Access.PacketFeatures = append(b.Access.PacketFeatures, connectivity.AdaptiveDatagramMTU)
	}
	b.Profile = profile
	b.Access.Adapters = nil
	p, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	ms := []*ClientManager{}
	hosts := []net.Conn{}
	routers := []*mesh.Router{}
	routerDone := make(chan error, 2)
	for i, who := range []string{"provider", "consumer"} {
		m := managerFixture(t)
		m.identity.NodeID = who
		m.config.NetworkSocket = "/unused/test-network.sock"
		m.bindings.disk.Network = s.Network
		m.bindings.disk.Consumer = who
		m.acceptResourceView(s, time.Now().Add(time.Minute))
		if who == "consumer" {
			m.bindings.disk.Bindings = []model.AccessBinding{b}
		} else {
			m.peering.services = []model.Service{s.Services[0].Local}
		}
		a := s.Addresses[i]
		m.native.Config = meshConfig{Enabled: true, Network: s.Network, Ownership: model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, Addresses: a.Prefixes, Interface: "ol-mesh", Table: 24500, Profile: profile, Path: "direct", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
		m.peering.rules[p.ID] = p
		if profile == connectivity.NativeIPsecProfile {
			setupNativeIPsecTest(t, ctx, m, p)
		}
		host, device := net.Pipe()
		router := mesh.New(packet.NewStream(device))
		m.native.router = router
		ms = append(ms, m)
		hosts = append(hosts, host)
		routers = append(routers, router)
		go func() { routerDone <- router.Run(ctx) }()
	}
	defer func() {
		cancel()
		for _, h := range hosts {
			h.Close()
		}
		for _, r := range routers {
			r.Close()
		}
		for range 2 {
			<-routerDone
		}
	}()
	a, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	bb, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bb.Close()
	ka, _ := connectivity.NewKey()
	kb, _ := connectivity.NewKey()
	qa, _ := connectivity.NewQUICKey()
	qb, _ := connectivity.NewQUICKey()
	done := make(chan error, 2)
	observe := func() *connectivity.Path {
		return &connectivity.Path{Kind: "direct", Carrier: "UDP", Security: "WireGuard", ConnectedAt: time.Now()}
	}
	var gateway *Gateway
	var gatewayURL string
	var gatewayClient *http.Client
	if signaling {
		g, server := enrollmentFixture(t)
		gateway = g
		gatewayURL = server.URL
		gatewayClient = server.Client()
		g.config.ResourceContracts = true
		if e := g.store.update(func(d *DiskState) error {
			d.Resources = s
			d.Nodes = append(d.Nodes, EnrolledNode{ID: "provider", Token: "provider-token"}, EnrolledNode{ID: "consumer", Token: "consumer-token"})
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		g.peering.mu.Lock()
		for _, m := range ms {
			who := m.snapshot().NodeID
			g.peering.catalog[who] = m.peerReport()
			g.peering.seen[who] = time.Now()
		}
		g.peering.mu.Unlock()
		if _, ok := g.peerRule(p.ID); !ok {
			t.Fatal("negotiated native rule missing")
		}
	}
	for i, c := range []*nativeTestDatagrams{{a, bb.LocalAddr()}, {bb, a.LocalAddr()}} {
		setup, stop := context.WithTimeout(ctx, 20*time.Second)
		key, remote := ka, kb.Public()
		if i == 1 {
			key, remote = kb, ka.Public()
		}
		go func() {
			defer stop()
			if signaling {
				state := ms[i].snapshot()
				state.GatewayURL = gatewayURL
				headers := http.Header{"X-Node-Id": []string{state.NodeID}, "Authorization": []string{"Bearer " + state.NodeID + "-token"}}
				done <- ms[i].servePeer(ctx, state, gatewayClient, headers, p, "", false)
			} else if profile == connectivity.NativeIPsecProfile {
				done <- ms[i].serveNativeIPsec(ctx, setup, stop, p, i == 0, c, key, remote, "test-execution", observe)
			} else if profile == connectivity.NativeQUICProfile {
				qk, qr := qa, qb.Public()
				if i == 1 {
					qk, qr = qb, qa.Public()
				}
				done <- ms[i].serveNativeQUIC(ctx, setup, stop, p, i == 0, c, qk, qr, observe)
			} else {
				done <- ms[i].serveNativeWireGuard(ctx, setup, stop, p, i == 0, c, key, remote, observe)
			}
		}()
	}
	joined := 0
	defer func() {
		cancel()
		for joined < 2 {
			<-done
			joined++
		}
	}()
	for end := time.Now().Add(20 * time.Second); routers[0].Links() != 1 || routers[1].Links() != 1; {
		select {
		case err := <-done:
			joined++
			t.Fatal("native session failed", err)
		default:
		}
		if time.Now().After(end) {
			t.Fatal("native packet endpoints did not attach")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if signaling {
		for _, router := range routers {
			routes := router.Routes()
			if len(routes) == 0 || routes[0].Health.Samples < 1 || routes[0].Health.RTTMS <= 0 {
				t.Fatal("authenticated probe was not attached to its business session", routes)
			}
		}
	}
	request := nativeFaultUDP("10.247.0.2", "10.247.0.1", 42000, 8080)
	reply := nativeFaultUDP("10.247.0.1", "10.247.0.2", 8080, 42000)
	for _, direction := range []struct {
		from, to int
		payload  []byte
	}{{1, 0, request}, {0, 1, reply}} {
		hosts[direction.from].SetWriteDeadline(time.Now().Add(2 * time.Second))
		hosts[direction.to].SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := packet.Write(hosts[direction.from], direction.payload); err != nil {
			t.Fatal(err)
		}
		got, err := packet.Read(hosts[direction.to])
		expected := direction.payload
		if profile == connectivity.NativeIPsecProfile {
			expected = ipsecRoutedTestPacket(expected)
		}
		if err != nil || !bytes.Equal(got, expected) {
			t.Fatal("native business packet changed", err)
		}
	}
	if len(feedback) > 0 && feedback[0] {
		for _, v6 := range []bool{false, true} {
			original := request
			if v6 {
				original = nativeFeedbackIPv6Request()
			}
			hosts[1].SetWriteDeadline(time.Now().Add(2 * time.Second))
			hosts[0].SetReadDeadline(time.Now().Add(2 * time.Second))
			if err := packet.Write(hosts[1], original); err != nil {
				t.Fatal(err)
			}
			if _, err := packet.Read(hosts[0]); err != nil {
				t.Fatal(err)
			}
			response := nativeFeedbackError(original)
			hosts[0].SetWriteDeadline(time.Now().Add(2 * time.Second))
			hosts[1].SetReadDeadline(time.Now().Add(2 * time.Second))
			if err := packet.Write(hosts[0], response); err != nil {
				t.Fatal(err)
			}
			got, err := packet.Read(hosts[1])
			if err != nil || !bytes.Equal(got, response) {
				t.Fatal("feedback did not traverse authenticated Mesh", v6, err)
			}
		}
	}
	if len(feedback) > 1 && feedback[1] {
		original := nativeOptionsPacket(nativeFeedbackIPv6Request())
		response := append([]byte(nil), original...)
		copy(response[8:24], original[24:40])
		copy(response[24:40], original[8:24])
		copy(response[48:50], original[50:52])
		copy(response[50:52], original[48:50])
		response[54], response[55] = 0, 0
		binary.BigEndian.PutUint16(response[54:56], packet.TransportChecksum(response, 48))
		for _, transfer := range []struct {
			from, to int
			b        []byte
		}{{1, 0, original}, {0, 1, response}} {
			hosts[transfer.from].SetWriteDeadline(time.Now().Add(2 * time.Second))
			hosts[transfer.to].SetReadDeadline(time.Now().Add(2 * time.Second))
			if err := packet.Write(hosts[transfer.from], transfer.b); err != nil {
				t.Fatal(err)
			}
			got, err := packet.Read(hosts[transfer.to])
			if err != nil || !bytes.Equal(got, transfer.b) {
				t.Fatal("IPv6 options changed or lost", profile, err)
			}
		}
	}
	if signaling {
		for _, m := range ms {
			m.peering.mu.Lock()
			status := m.peering.statuses[p.ID]
			m.peering.mu.Unlock()
			security := "QUIC/TLS1.3"
			if profile == connectivity.NativeWireGuardProfile {
				security = "WireGuard"
			}
			if profile == connectivity.NativeIPsecProfile {
				security = "IPsec/IKEv2"
			}
			if status.Path == nil || status.Path.Security != security || status.Path.Carrier != "HTTPS" {
				t.Fatal("wrong native signaling path", status)
			}
		}
		if e := gateway.store.update(func(d *DiskState) error { d.Resources.Grants[0].Enabled = false; return nil }); e != nil {
			t.Fatal(e)
		}
	}
	// Revoke the active assignment; queued/new packets and idle sessions must stop.
	for _, m := range ms {
		m.peering.mu.Lock()
		r := m.peering.rules[p.ID]
		r.Enabled = false
		m.peering.rules[p.ID] = r
		m.peering.mu.Unlock()
	}
	for joined < 2 {
		select {
		case <-done:
			joined++
		case <-time.After(2 * time.Second):
			t.Fatal("revoked native session remained alive")
		}
	}
	for i, r := range routers {
		if r.Links() != 0 || ms[i].native.router != r {
			t.Fatal("revocation damaged shared router or retained link")
		}
	}
	before := routers[1].Metrics().Unrouted
	if err := packet.Write(hosts[1], request); err != nil {
		t.Fatal("shared local interface closed", err)
	}
	for end := time.Now().Add(time.Second); routers[1].Metrics().Unrouted == before; {
		if time.Now().After(end) {
			t.Fatal("ungranted packet not rejected")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNativeWireGuardAutomaticBindingAndLocalCapability(t *testing.T) {
	testNativePacketAutomaticBindingAndLocalCapability(t, connectivity.NativeWireGuardProfile)
}
func TestNativeQUICAutomaticBindingAndLocalCapability(t *testing.T) {
	testNativePacketAutomaticBindingAndLocalCapability(t, connectivity.NativeQUICProfile)
}
func testNativePacketAutomaticBindingAndLocalCapability(t *testing.T, profile string) {
	s, _ := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	c := meshConfig{Enabled: true, AutoConnect: true, Network: s.Network, Ownership: *s.Grants[0].Sources, Addresses: s.Addresses[1].Prefixes, Interface: "ol-mesh", Table: 24000, Profile: profile, Path: "auto", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
	if err := validateMeshConfig(c, s, "consumer", time.Now()); err != nil {
		t.Fatal(err)
	}
	m.native.Config = c
	if err := m.meshBindings(c); err != nil {
		t.Fatal(err)
	}
	if len(m.bindings.disk.Bindings) != 1 {
		t.Fatal("automatic binding missing")
	}
	b := m.bindings.disk.Bindings[0]
	if b.Profile != c.Profile || len(b.Access.Adapters) != 0 || b.Access.Protocol != "ip-native" {
		t.Fatal("acquisition or adapter conflated", b)
	}
	m.config.NetworkSocket = "/unused/test-network.sock"
	found := false
	for _, v := range m.peerReport().ExecutionCapabilities {
		found = found || v.Profile == profile
	}
	if !found {
		t.Fatal("implemented local profile not declared")
	}
	c.Profile = "unknown"
	if validateMeshConfig(c, s, "consumer", time.Now()) == nil {
		t.Fatal("unknown automatic profile")
	}
	s.Grants[0].Enabled = false
	c.Profile = profile
	if err := m.meshBindings(c); err != nil {
		t.Fatal(err)
	}
	if len(m.bindings.disk.Bindings) != 0 {
		t.Fatal("auto mode recreated revoked permission")
	}
}

func nativeOptionsPacket(b []byte) []byte {
	out := make([]byte, len(b)+8)
	copy(out, b[:40])
	out[6] = 60
	copy(out[40:48], []byte{b[6], 0, 1, 4, 0, 0, 0, 0})
	copy(out[48:], b[40:])
	binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
	return out
}
func TestNativeWireGuardIPv6OptionsBusinessAndRevocation(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeWireGuardProfile, false, false, true)
}
func TestNativeQUICIPv6OptionsBusinessAndRevocation(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeQUICProfile, false, false, true)
}

func TestNativeWireGuardAdaptiveMTUBusinessAndRevocation(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeWireGuardProfile, true, true, true, true)
}
