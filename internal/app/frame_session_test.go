package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"stunturn/internal/transport/frame"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func frameFixture(t *testing.T, networks ...string) (*resourceState, model.AccessBinding, []frameConfig) {
	t.Helper()
	s, _ := nativeFixture(t, networks...)
	s.Schema = 6
	s.Grants = nil
	s.Services = nil
	d := model.BridgeDomain{Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: security.RandomID(), Revision: security.RandomID()}, Name: "frame", RoutingDomain: s.Addresses[0].RoutingDomain, VNI: 42, MTU: 1280, Enabled: true}
	s.BridgeDomains = []model.BridgeDomain{d}
	var configs []frameConfig
	for i, a := range s.Addresses {
		mac := model.MACAllocation{Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: security.RandomID(), Revision: security.RandomID()}, Domain: d.Ref, Owner: a.Owner, MAC: []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}[i], IPs: model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, ExpiresAt: a.ExpiresAt, Enabled: true}
		s.MACs = append(s.MACs, mac)
		configs = append(configs, frameConfig{Enabled: true, Ownership: model.FrameAuthorization{Domain: d.Ref, Allocations: []model.ResourceRef{mac.Ref}}, Addresses: a.Prefixes, Interface: "ol-frame", Table: 24560, Path: "https", AutoConnect: true, Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Ports: model.PortSet{All: true}, BroadcastPPS: 10})
	}
	policy := framePolicy(configs[0])
	local := model.Service{ID: "frame", Name: "frame", Kind: "frame", Enabled: true, Frame: &policy}
	def, e := publishedDefinition(s.Network, "provider", local)
	if e != nil {
		t.Fatal(e)
	}
	s.Services = []publishedService{{Definition: def, Local: local}}
	g, e := createResourceGrant(s, grantRequest{ID: security.RandomID(), Service: def.Ref, Consumer: "consumer", FrameSources: &configs[1].Ownership})
	if e != nil {
		t.Fatal(e)
	}
	s.Grants = []model.AccessGrant{g}
	b := frameBinding(g, "consumer", "https")
	if e = s.validate(); e != nil {
		t.Fatal(e)
	}
	return s, b, configs
}

type testFrameEndpoint struct{ net.Conn }

func (e testFrameEndpoint) ReadFrame() ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(e.Conn, h[:]); err != nil {
		return nil, err
	}
	b := make([]byte, int(binary.BigEndian.Uint16(h[:])))
	_, err := io.ReadFull(e.Conn, b)
	return b, err
}
func (e testFrameEndpoint) WriteFrame(b []byte) error {
	wire := binary.BigEndian.AppendUint16(nil, uint16(len(b)))
	wire = append(wire, b...)
	_, err := e.Write(wire)
	return err
}
func frameTestEthernet(ip []byte, providerSource bool) []byte {
	b := make([]byte, 14+len(ip))
	copy(b[:6], []byte{2, 0, 0, 0, 0, 1})
	copy(b[6:12], []byte{2, 0, 0, 0, 0, 2})
	if providerSource {
		b[5], b[11] = 2, 1
	}
	b[12] = 8
	if ip[0]>>4 == 6 {
		b[12], b[13] = 0x86, 0xdd
	}
	copy(b[14:], ip)
	return b
}
func TestFrameSignalingBusinessAndRevocation(t *testing.T) {
	s, b, configs := frameFixture(t)
	p, e := resourceRule(s, b)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var ms []*ClientManager
	var hosts []testFrameEndpoint
	var switches []*frame.Switch
	for i, who := range []string{"provider", "consumer"} {
		m := managerFixture(t)
		m.identity.NodeID = who
		m.config.NetworkSocket = "/test/unused"
		m.bindings.disk.Network = s.Network
		m.bindings.disk.Consumer = who
		m.acceptResourceView(s, time.Now().Add(time.Minute))
		if i == 0 {
			m.peering.services = []model.Service{s.Services[0].Local}
		} else {
			m.bindings.disk.Bindings = []model.AccessBinding{b}
		}
		m.frames.configs = []frameConfig{configs[i]}
		m.peering.rules[p.ID] = p
		host, dev := net.Pipe()
		mac, _ := model.CanonicalMAC(s.MACs[i].MAC)
		sw, e := frame.NewSwitch(ctx, testFrameEndpoint{dev}, []frame.MAC{frame.MAC(mac)})
		if e != nil {
			t.Fatal(e)
		}
		m.frames.switches[s.BridgeDomains[0].Ref.ID] = sw
		ms = append(ms, m)
		hosts = append(hosts, testFrameEndpoint{host})
		switches = append(switches, sw)
	}
	defer func() {
		cancel()
		for _, h := range hosts {
			h.Close()
		}
		for _, sw := range switches {
			sw.Close()
		}
	}()
	g, server := enrollmentFixture(t)
	g.config.ResourceContracts = true
	if e = g.store.update(func(d *DiskState) error {
		d.Resources = s
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "provider", Token: "provider-token"}, EnrolledNode{ID: "consumer", Token: "consumer-token"})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	g.peering.mu.Lock()
	for _, m := range ms {
		node := m.snapshot().NodeID
		g.peering.catalog[node] = m.peerReport()
		g.peering.seen[node] = time.Now()
	}
	g.peering.mu.Unlock()
	if _, ok := g.peerRule(p.ID); !ok {
		t.Fatal("frame rule not negotiated")
	}
	done := make(chan error, 2)
	for _, m := range ms {
		go func() {
			state := m.snapshot()
			state.GatewayURL = server.URL
			m.maintainPeers(ctx, state, server.Client(), http.Header{"X-Node-Id": []string{state.NodeID}, "Authorization": []string{"Bearer " + state.NodeID + "-token"}})
			done <- nil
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
	for end := time.Now().Add(20 * time.Second); switches[0].Links() != 1 || switches[1].Links() != 1; {
		select {
		case e := <-done:
			joined++
			t.Fatal(e)
		default:
		}
		if time.Now().After(end) {
			t.Fatal("frame not attached")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, pair := range [][2]string{{"10.247.0.2", "10.247.0.1"}, {"fd42:247::2", "fd42:247::1"}} {
		for _, direction := range []struct {
			from, to int
			b        []byte
		}{{1, 0, frameTestEthernet(frameTestUDP(pair[0], pair[1], 42000, 8080), false)}, {0, 1, frameTestEthernet(frameTestUDP(pair[1], pair[0], 8080, 42000), true)}} {
			hosts[direction.from].SetWriteDeadline(time.Now().Add(2 * time.Second))
			hosts[direction.to].SetReadDeadline(time.Now().Add(2 * time.Second))
			if e = hosts[direction.from].WriteFrame(direction.b); e != nil {
				t.Fatal(e)
			}
			got, e := hosts[direction.to].ReadFrame()
			if e != nil || !bytes.Equal(got, direction.b) {
				t.Fatal("frame business changed", e)
			}
		}
	}
	for _, m := range ms {
		m.peering.mu.Lock()
		status := m.peering.statuses[p.ID]
		m.peering.mu.Unlock()
		if status.Path == nil || status.Path.Security != "QUIC/TLS1.3" || status.Path.Carrier != "HTTPS" {
			t.Fatal("wrong frame path")
		}
	}
	cookie, csrf := login(t, g)
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/grants/"+s.Grants[0].Ref.ID, nil, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	faultEventually(t, 8*time.Second, func() bool { return switches[0].Links() == 0 && switches[1].Links() == 0 })
	for _, sw := range switches {
		if sw.Links() != 0 || sw.Err() != nil {
			t.Fatal("revocation retained port or killed shared TAP")
		}
	}
	cancel()
	for joined < 2 {
		select {
		case <-done:
			joined++
		case <-time.After(3 * time.Second):
			t.Fatal("revoked frame stayed alive")
		}
	}
}
func TestFrameBindingsUseOnlyGrantsAndKernelPolicy(t *testing.T) {
	s, _, configs := frameFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	m.frames.configs = []frameConfig{configs[1]}
	if e := m.frameBindings(m.frames.snapshot()); e != nil {
		t.Fatal(e)
	}
	if len(m.bindings.disk.Bindings) != 1 {
		t.Fatal("missing binding")
	}
	r, until, e := m.frameRequest(configs[1])
	if e != nil || len(r.Resources) < 4 || !until.After(time.Now()) {
		t.Fatal("missing kernel policy", e)
	}
	if m.bindings.disk.Bindings[0].Profile != connectivity.FrameQUICProfile {
		t.Fatal("frame adapted")
	}
	s.Grants[0].Enabled = false
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	if e = m.frameBindings(m.frames.snapshot()); e != nil {
		t.Fatal(e)
	}
	if len(m.bindings.disk.Bindings) != 0 {
		t.Fatal("revoked binding remained")
	}
	if _, _, e = m.frameRequest(configs[1]); e == nil {
		t.Fatal("revoked MAC gate remained")
	}
}

func frameTestUDP(src, dst string, sp, dp uint16) []byte {
	a, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	if a.Is4() {
		return nativeFaultUDP(src, dst, sp, dp)
	}
	b := make([]byte, 52)
	b[0], b[6], b[7] = 0x60, 17, 64
	binary.BigEndian.PutUint16(b[4:6], 12)
	copy(b[8:24], a.AsSlice())
	copy(b[24:40], d.AsSlice())
	binary.BigEndian.PutUint16(b[40:42], sp)
	binary.BigEndian.PutUint16(b[42:44], dp)
	binary.BigEndian.PutUint16(b[44:46], 12)
	copy(b[48:], "mesh")
	binary.BigEndian.PutUint16(b[46:48], packet.TransportChecksum(b, 40))
	return b
}

func TestFrameControlLossKeepsValidPolicyThenClosesAtCacheExpiry(t *testing.T) {
	s, _, configs := frameFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.frames.configs = []frameConfig{configs[1]}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	if e := m.frameBindings(m.frames.snapshot()); e != nil {
		t.Fatal(e)
	}
	// No live coordinator or session assignment is needed to derive kernel intent.
	req, until, e := m.frameRequest(configs[1])
	if e != nil || !until.After(time.Now()) {
		t.Fatal(e)
	}
	m.bindings.mu.Lock()
	m.bindings.lease.Revoke()
	m.bindings.mu.Unlock()
	if _, _, e = m.frameRequest(configs[1]); e == nil {
		t.Fatal("expired cache renewed kernel lease")
	}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	after, _, e := m.frameRequest(configs[1])
	if e != nil || after.Revision != req.Revision {
		t.Fatal("cache recovery changed kernel policy", e)
	}
}

func TestFrameTopologyWithdrawsRevokedMACAndDomain(t *testing.T) {
	s, b, configs := frameFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.bindings.disk.Consumer = "consumer"
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.frames.configs = []frameConfig{configs[1]}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	view := m.topologyRead(time.Now())
	if len(view.Edges) != 1 || len(view.Services) != 1 || len(view.Services[0].MACs) != 1 || view.Services[0].Domain == nil {
		t.Fatal("authorized frame topology missing")
	}
	for _, target := range []string{"mac", "domain"} {
		next := cloneResources(t, s)
		if target == "mac" {
			next.MACs[1].Enabled = false
		} else {
			next.BridgeDomains[0].Enabled = false
		}
		m.acceptResourceView(next, time.Now().Add(time.Minute))
		if len(m.topologyRead(time.Now()).Edges) != 0 {
			t.Fatal("revoked frame topology retained", target)
		}
	}
}
