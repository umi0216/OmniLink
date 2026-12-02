//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"stunturn/internal/platform/tun"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func TestNativeMeshKernelNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_NATIVE_NAMESPACE") != "1" {
		if e := exec.Command("unshare", "-Urn", "true").Run(); e != nil {
			t.Skip("user namespaces unavailable")
		}
		if _, e := exec.LookPath("nft"); e != nil {
			t.Skip("nft unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestNativeMeshKernelNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_NATIVE_NAMESPACE=1")
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("%v\n%s", e, b)
		}
		t.Log(string(b))
		return
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 0, ip: ip}
	if e := l.EnableKernelGuard(); e != nil {
		t.Fatal(e)
	}
	m, e := Open(filepath.Join(t.TempDir(), "journal"), l, 30*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	r := guardedRequest(t)
	r.Mesh = true
	guard, _ := DecodeGuard(r.Resources[1])
	outgoing := guard
	outgoing.Interface = ""
	outgoing.IPv6Options = true
	outgoing.Networks = []string{"tcp", "udp", "icmp"}
	incoming := outgoing
	incoming.Direction = "provider"
	incoming.Sources, incoming.Destinations = incoming.Destinations, incoming.Sources
	r.Resources[1] = resourceSpec(t, Firewall, "guard", GuardSpec{Interface: guard.Interface, Policies: []GuardSpec{outgoing, incoming}})
	var resources []Resource
	for _, v := range r.Resources {
		if v.Kind == Rule {
			var s RuleSpec
			json.Unmarshal(v.Spec, &s)
			if s.BypassService {
				continue
			}
			s.Mesh = true
			v = resourceSpec(t, Rule, v.ID, s)
		}
		if v.Kind == Route {
			var s RouteSpec
			json.Unmarshal(v.Spec, &s)
			for i := range s.Routes {
				if !s.Routes[i].Blackhole {
					s.Routes[i].Source = "198.18.99.2"
					if strings.Contains(s.Routes[i].Destination, ":") {
						s.Routes[i].Source = "fd42:40::2"
					}
				}
			}
			v = resourceSpec(t, Route, v.ID, s)
		}
		resources = append(resources, v)
	}
	r.Resources = resources
	plan := txnPlan(t, m, r)
	s, applyErr := m.Apply(ctx, plan)
	if applyErr != nil {
		g, _ := DecodeGuard(r.Resources[1])
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", guardTable(g))
		expected, _ := json.Marshal(guardObjects(g, s.Transaction))
		t.Fatalf("%v actual=%s expected=%s", applyErr, dump, expected)
	}
	ref := TransactionRef{r.Owner, s.Transaction}
	if e = m.Renew(ctx, GuardLease{TransactionRef: ref, Until: time.Now().Add(MaxGuardLease)}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	dev, e := tun.Open("ol-check")
	if e != nil {
		t.Fatal(e)
	}
	defer dev.Close()
	if _, e = l.run(ctx, "link", "set", "lo", "up"); e != nil {
		t.Fatal(e)
	}
	// Same UID as the service: no UID-bypass can steal virtual destination traffic.
	packets := make(chan []byte, 16)
	go func() {
		for {
			b, e := dev.ReadPacket()
			if e != nil {
				return
			}
			packets <- b
		}
	}()
	for _, pair := range [][2]string{{"198.18.99.2", "198.19.0.1"}, {"fd42:40::2", "fd42:41::1"}} {
		c, e := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(pair[1]), Port: 8080})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = c.Write([]byte("mesh-native")); e != nil {
			t.Fatal(e)
		}
		select {
		case b := <-packets:
			f, ok := packet.ParseNative(b)
			if !ok || f.Source.String() != pair[0] || f.Destination.String() != pair[1] {
				t.Fatal("wrong source/route", f)
			}
		case <-time.After(time.Second):
			t.Fatal("native route missing")
		}
		c.Close()
		// Echo reaches a real kernel IP endpoint and returns via owned PBR.
		b := nativeEcho(pair[1], pair[0])
		if b[0]>>4 == 6 {
			withOptions := make([]byte, len(b)+8)
			copy(withOptions, b[:40])
			withOptions[6] = 60
			copy(withOptions[40:48], []byte{58, 0, 1, 4, 0, 0, 0, 0})
			copy(withOptions[48:], b[40:])
			binary.BigEndian.PutUint16(withOptions[4:6], uint16(len(withOptions)-40))
			b = withOptions
			if _, ok := packet.ParseNativeOptions(b, true); !ok {
				t.Fatal("option fixture invalid")
			}
		}
		if e = dev.WritePacket(b); e != nil {
			t.Fatal(e)
		}
		select {
		case reply := <-packets:
			f, ok := packet.ParseNative(reply)
			if !ok || f.Network != "icmp" || !f.EchoReply || f.Source.String() != pair[0] {
				t.Fatalf("native ICMP reply invalid: %x %+v", reply, f)
			}
		case <-time.After(time.Second):
			t.Fatal("native echo reply missing")
		}
	}
	// A later physical route collision prevents lease renewal; no takeover.
	if _, e = l.run(ctx, "route", "add", "198.19.0.1/32", "dev", "lo"); e != nil {
		t.Fatal(e)
	}
	if m.Renew(ctx, GuardLease{TransactionRef: ref, Until: time.Now().Add(MaxGuardLease)}) == nil {
		t.Fatal("physical route collision renewed")
	}
	if _, e = l.run(ctx, "route", "del", "198.19.0.1/32", "dev", "lo"); e != nil {
		t.Fatal(e)
	}
	dev.Close()
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
}

func nativeEcho(source, target string) []byte {
	src, dst := net.ParseIP(source), net.ParseIP(target)
	h := 20
	if src.To4() == nil {
		h = 40
	}
	b := make([]byte, h+12)
	if h == 20 {
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[8] = 64
		b[9] = 1
		copy(b[12:16], src.To4())
		copy(b[16:20], dst.To4())
		b[h] = 8
		binary.BigEndian.PutUint16(b[10:12], nativeChecksum(b[:20]))
	} else {
		b[0] = 0x60
		binary.BigEndian.PutUint16(b[4:6], 12)
		b[6] = 58
		b[7] = 64
		copy(b[8:24], src.To16())
		copy(b[24:40], dst.To16())
		b[h] = 128
	}
	binary.BigEndian.PutUint16(b[h+4:h+6], 42)
	binary.BigEndian.PutUint16(b[h+6:h+8], 1)
	copy(b[h+8:], "mesh")
	sum := nativeChecksum(b[h:])
	if h == 40 {
		sum = packet.TransportChecksum(b, h)
	}
	binary.BigEndian.PutUint16(b[h+2:h+4], sum)
	return b
}
func nativeChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestNativeGuardLegacyICMPCodeRepresentation(t *testing.T) {
	for _, p := range []struct{ protocol, symbol string }{{"icmp", "net-unreachable"}, {"icmpv6", "no-route"}} {
		canonical := func(right any) string {
			b, _ := json.Marshal(nftMatch(nftPayload(p.protocol, "code"), right, "=="))
			var v any
			json.Unmarshal(b, &v)
			b, _ = json.Marshal(normalizeNFT(v))
			return string(b)
		}
		if canonical(p.symbol) != canonical(0) {
			t.Fatal("equivalent old nft output rejected")
		}
		if canonical("unknown") == canonical(0) || canonical(1) == canonical(0) {
			t.Fatal("unexpected ICMP code accepted")
		}
	}
}
