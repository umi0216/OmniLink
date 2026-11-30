package frame

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

var leftMAC = MAC{2, 0, 0, 0, 0, 1}
var rightMAC = MAC{2, 0, 0, 0, 0, 2}

func guardFixture(t *testing.T, rate int) (*Guard, *bool) {
	t.Helper()
	domain := model.BridgeDomain{Schema: 1, Ref: model.ResourceRef{Network: "test", ID: "domain", Revision: "v1"}, Name: "private", RoutingDomain: "l2", VNI: 42, MTU: 1280, Enabled: true}
	makePolicy := func(owner, mac, ip4, ip6 string) model.FrameSourcePolicy {
		m, _ := model.CanonicalMAC(mac)
		return model.FrameSourcePolicy{Domain: domain, Owner: owner, ExpiresAt: time.Now().Add(time.Hour), Sources: []model.FrameSource{{Allocation: model.MACAllocation{MAC: mac, Ref: model.ResourceRef{Network: "test", ID: owner, Revision: "v1"}}, IPs: model.SourcePolicy{Prefixes: []string{ip4, ip6}}, LinkLocal: model.MACLinkLocal(m).String()}}}
	}
	a, b := makePolicy("a", "02:00:00:00:00:01", "10.42.0.1/32", "fd42::1/128"), makePolicy("b", "02:00:00:00:00:02", "10.42.0.2/32", "fd42::2/128")
	valid := true
	g, e := NewGuard(a, b, model.FramePolicy{Families: []string{"ipv4", "ipv6"}, Targets: model.FrameAuthorization{Domain: domain.Ref, Allocations: []model.ResourceRef{b.Sources[0].Allocation.Ref}}, Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{Values: []uint16{8080}}, BroadcastPPS: rate}, func() error {
		if !valid {
			return errors.New("revoked")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return g, &valid
}
func ethernet(src, dst MAC, kind uint16, payload []byte) []byte {
	b := make([]byte, 14+len(payload))
	copy(b[:6], dst[:])
	copy(b[6:12], src[:])
	binary.BigEndian.PutUint16(b[12:14], kind)
	copy(b[14:], payload)
	return b
}
func arp(src, dst MAC, srcIP, dstIP string, reply bool) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 0x0800)
	b[4], b[5] = 6, 4
	b[7] = 1
	copy(b[8:14], src[:])
	copy(b[14:18], netip.MustParseAddr(srcIP).AsSlice())
	copy(b[24:28], netip.MustParseAddr(dstIP).AsSlice())
	if reply {
		b[7] = 2
		copy(b[18:24], dst[:])
	}
	return ethernet(src, dst, 0x0806, b)
}
func udp(src, dst string, sp, dp uint16) []byte {
	a, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	h := 20
	if a.Is6() {
		h = 40
	}
	b := make([]byte, h+12)
	if a.Is6() {
		b[0], b[6], b[7] = 0x60, 17, 64
		binary.BigEndian.PutUint16(b[4:6], 12)
		copy(b[8:24], a.AsSlice())
		copy(b[24:40], d.AsSlice())
	} else {
		b[0], b[8], b[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		copy(b[12:16], a.AsSlice())
		copy(b[16:20], d.AsSlice())
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	}
	binary.BigEndian.PutUint16(b[h:h+2], sp)
	binary.BigEndian.PutUint16(b[h+2:h+4], dp)
	binary.BigEndian.PutUint16(b[h+4:h+6], 12)
	copy(b[h+8:], "data")
	binary.BigEndian.PutUint16(b[h+6:h+8], packet.TransportChecksum(b, h))
	return b
}
func TestGuardMACIPFlowAndRevocation(t *testing.T) {
	g, valid := guardFixture(t, 20)
	for _, ips := range [][2]string{{"10.42.0.1", "10.42.0.2"}, {"fd42::1", "fd42::2"}} {
		kind := uint16(0x0800)
		if netip.MustParseAddr(ips[0]).Is6() {
			kind = 0x86dd
		}
		request := ethernet(leftMAC, rightMAC, kind, udp(ips[0], ips[1], 40000, 8080))
		reply := ethernet(rightMAC, leftMAC, kind, udp(ips[1], ips[0], 8080, 40000))
		if g.Allow(reply, false) {
			t.Fatal("unrequested reverse flow")
		}
		if !g.Allow(request, true) || !g.Allow(reply, false) {
			t.Fatal("authorized frame flow denied")
		}
		for _, change := range []func([]byte){func(b []byte) { b[11] = 3 }, func(b []byte) { b[5] = 3 }, func(b []byte) { b[12], b[13] = 0x81, 0 }} {
			b := append([]byte(nil), request...)
			change(b)
			if g.Allow(b, true) {
				t.Fatal("forged MAC/VLAN accepted")
			}
		}
		*valid = false
		if g.Allow(request, true) || g.Allow(reply, false) {
			t.Fatal("revoked frames forwarded")
		}
		*valid = true
	}
	if g.Allow(ethernet(leftMAC, rightMAC, 0x0800, udp("10.42.0.9", "10.42.0.2", 40000, 8080)), true) {
		t.Fatal("forged source IP")
	}
	if g.Allow(ethernet(leftMAC, rightMAC, 0x0800, udp("10.42.0.1", "10.42.0.2", 40000, 22)), true) {
		t.Fatal("target policy bypass")
	}
}
func TestGuardARPAndBroadcastBudget(t *testing.T) {
	g, valid := guardFixture(t, 2)
	request := arp(leftMAC, Broadcast, "10.42.0.1", "10.42.0.2", false)
	if !g.Allow(request, true) || !g.Allow(request, true) || g.Allow(request, true) {
		t.Fatal("broadcast budget not bounded")
	}
	if !g.Allow(arp(rightMAC, leftMAC, "10.42.0.2", "10.42.0.1", true), false) {
		t.Fatal("valid ARP reply denied")
	}
	for _, b := range [][]byte{arp(rightMAC, leftMAC, "10.42.0.1", "10.42.0.1", true), arp(leftMAC, Broadcast, "10.42.0.1", "10.42.0.99", false)} {
		if g.Allow(b, false) {
			t.Fatal("ARP poisoning accepted")
		}
	}
	*valid = false
	if g.Allow(arp(rightMAC, leftMAC, "10.42.0.2", "10.42.0.1", true), false) {
		t.Fatal("revoked ARP accepted")
	}
}
func nd(src, dst, target string, mac MAC, reply bool) []byte {
	s, d, a := netip.MustParseAddr(src), netip.MustParseAddr(dst), netip.MustParseAddr(target)
	b := make([]byte, 72)
	b[0], b[6], b[7] = 0x60, 58, 255
	binary.BigEndian.PutUint16(b[4:6], 32)
	copy(b[8:24], s.AsSlice())
	copy(b[24:40], d.AsSlice())
	b[40] = 135
	copy(b[48:64], a.AsSlice())
	b[64], b[65] = 1, 1
	copy(b[66:72], mac[:])
	if reply {
		b[40] = 136
		b[44] = 0x60
		b[64] = 2
	}
	binary.BigEndian.PutUint16(b[42:44], packet.TransportChecksum(b, 40))
	return b
}
func TestGuardNeighborDiscovery(t *testing.T) {
	g, _ := guardFixture(t, 20)
	group, dest := solicitedNode(netip.MustParseAddr("fd42::2"))
	request := ethernet(leftMAC, dest, 0x86dd, nd("fd42::1", group.String(), "fd42::2", leftMAC, false))
	reply := ethernet(rightMAC, leftMAC, 0x86dd, nd("fd42::2", "fd42::1", "fd42::2", rightMAC, true))
	if !g.Allow(request, true) || !g.Allow(reply, false) {
		t.Fatal("legitimate ND denied")
	}
	for _, change := range []func([]byte){func(b []byte) { b[14+7] = 64 }, func(b []byte) { b[14+71] = 3 }, func(b []byte) { b[14+44] = 0xe0 }, func(b []byte) { b[14+63] = 3 }} {
		b := append([]byte(nil), reply...)
		change(b)
		b[56], b[57] = 0, 0
		binary.BigEndian.PutUint16(b[56:58], packet.TransportChecksum(b[14:], 40))
		if g.Allow(b, false) {
			t.Fatal("ND spoof/router privilege accepted")
		}
	}
}
