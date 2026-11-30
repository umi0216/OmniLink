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
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/platform/tun"
	"stunturn/internal/transport/packet"
)

func natRequest(t *testing.T) Request {
	r := siteRequest(t)
	g, _ := DecodeGuard(r.Resources[1])
	forward := true
	g.Forwarding = &forward
	g.PostDNAT = true
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	for _, family := range []string{"ipv4", "ipv6"} {
		s := NATSpec{Mode: "masquerade", Interface: "lan0", Overlay: "ol-check", Family: family}
		for _, p := range GuardPolicies(g) {
			if p.Direction != "provider" {
				continue
			}
			p.Interface = ""
			p.Sources = filterFamily(p.Sources, family)
			p.Destinations = filterFamily(p.Destinations, family)
			s.Policies = append(s.Policies, p)
		}
		r.Resources = append(r.Resources, resourceSpec(t, NAT, "nat-"+family, s))
	}
	return r
}
func filterFamily(values []string, family string) []string {
	var out []string
	for _, s := range values {
		if familyOf(s) == family {
			out = append(out, s)
		}
	}
	return out
}
func natReceive(t *testing.T, fd int, source, destination string, network string) []byte {
	t.Helper()
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 50)
		b := make([]byte, 4096)
		n, _, err := unix.Recvfrom(fd, b, 0)
		if err != nil || n < 14 {
			continue
		}
		f, ok := packet.ParseNative(b[14:n])
		if ok && f.Source.String() == source && f.Destination.String() == destination && f.Network == network {
			return b[14:n]
		}
	}
	t.Fatalf("NAT packet missing %s -> %s", source, destination)
	return nil
}
func TestSiteNATNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_NAT_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
			t.Skip("network namespaces unavailable")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			t.Skip("nft unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestSiteNATNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_NAT_NAMESPACE=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		t.Log(string(output))
		return
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 0, ip: ip, siteNAT: true}
	if err := l.EnableKernelGuard(); err != nil {
		t.Fatal(err)
	}
	if err := l.EnableSiteRouting(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"link", "add", "lan0", "type", "veth", "peer", "name", "host0"}, {"link", "set", "lan0", "up"}, {"link", "set", "host0", "up"}, {"address", "add", "198.18.50.1/24", "dev", "lan0"}, {"-6", "address", "add", "fd42:50::1/64", "dev", "lan0", "nodad"}} {
		if _, err := l.run(ctx, args...); err != nil {
			t.Fatal(err)
		}
	}
	host, _ := net.InterfaceByName("host0")
	for _, pair := range [][2]string{{"-4", "198.18.50.2"}, {"-6", "fd42:50::2"}} {
		if _, err := l.run(ctx, pair[0], "neigh", "add", pair[1], "lladdr", host.HardwareAddr.String(), "dev", "lan0", "nud", "permanent"); err != nil {
			t.Fatal(err)
		}
	}
	ledgerPath := filepath.Join(t.TempDir(), "ledger")
	m, err := Open(ledgerPath, l, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	r := natRequest(t)
	p := txnPlan(t, m, r)
	s, err := m.Apply(ctx, p)
	if err != nil {
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "ruleset")
		t.Fatalf("apply: %v\n%s", err, dump)
	}
	if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err != nil {
		t.Fatal(err)
	}
	dev, err := tun.Open("ol-check")
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	replies := make(chan []byte, 4)
	go func() {
		for {
			b, err := dev.ReadPacket()
			if err != nil {
				return
			}
			select {
			case replies <- b:
			default:
			}
		}
	}()
	fd := siteRawSocket(t, "host0")
	for _, pair := range [][3]string{{"198.19.0.2", "198.18.50.1", "198.18.50.2"}, {"fd42:41::2", "fd42:50::1", "fd42:50::2"}} {
		if err = dev.WritePacket(nativeEcho(pair[0], pair[2])); err != nil {
			t.Fatal(err)
		}
		translated := natReceive(t, fd, pair[1], pair[2], "icmp")
		reply := nativeEcho(pair[2], pair[1])
		h := 20
		typ := byte(0)
		if reply[0]>>4 == 6 {
			h = 40
			typ = 129
		}
		copy(reply[h+4:h+8], translated[h+4:h+8])
		reply[h] = typ
		reply[h+2] = 0
		reply[h+3] = 0
		sum := nativeChecksum(reply[h:])
		if h == 40 {
			sum = packet.TransportChecksum(reply, h)
		}
		binary.BigEndian.PutUint16(reply[h+2:h+4], sum)
		siteInject(t, fd, "host0", "lan0", reply)
		select {
		case b := <-replies:
			f, ok := packet.ParseNative(b)
			if !ok || f.Source.String() != pair[2] || f.Destination.String() != pair[0] {
				t.Fatal("wrong NAT return path", f)
			}
		case <-time.After(time.Second):
			t.Fatal("NAT return did not reach original source")
		}
	}

	for _, pair := range [][3]string{{"198.19.0.2", "198.18.50.1", "198.18.50.2"}, {"fd42:41::2", "fd42:50::1", "fd42:50::2"}} {
		for _, protocol := range []string{"udp", "tcp"} {
			request := providerUDP(pair[0], pair[2], 32000, 8080)
			if protocol == "tcp" {
				request = natTCP(pair[0], pair[2], 32001, 8080, 42, 0, 2)
			}
			if err = dev.WritePacket(request); err != nil {
				t.Fatal(err)
			}
			translated := natReceive(t, fd, pair[1], pair[2], protocol)
			h := 20
			if translated[0]>>4 == 6 {
				h = 40
			}
			port := binary.BigEndian.Uint16(translated[h : h+2])
			reply := providerUDP(pair[2], pair[1], 8080, port)
			if protocol == "tcp" {
				reply = natTCP(pair[2], pair[1], 8080, port, 100, 43, 18)
			}
			siteInject(t, fd, "host0", "lan0", reply)
			select {
			case b := <-replies:
				f, ok := packet.ParseNative(b)
				if !ok || f.Source.String() != pair[2] || f.Destination.String() != pair[0] || f.Network != protocol {
					t.Fatal("wrong NAT return flow", f)
				}
			case <-time.After(time.Second):
				t.Fatal("NAT transport return failed", protocol)
			}
		}
	}
	for _, res := range r.Resources {
		if res.Kind == NAT {
			var n NATSpec
			json.Unmarshal(res.Spec, &n)
			flows, err := dumpOwnedConntrack(ctx, natLabel(n, s.Transaction))
			if err != nil || len(flows) != 3 {
				t.Fatal("NAT ownership label does not match kernel", len(flows), err)
			}
			for _, flow := range flows {
				if !natFlowAllowed(n, flow.flow) {
					t.Fatal("actual NAT flow not in saved policy")
				}
			}
		}
	}

	// Valid source/target ownership remains enforced both before and after NAT.
	for _, src := range []string{"198.20.0.2", "fd43:41::2"} {
		dst := "198.18.50.2"
		if familyOf(src) == "ipv6" {
			dst = "fd42:50::2"
		}
		if err = dev.WritePacket(nativeEcho(src, dst)); err != nil {
			t.Fatal(err)
		}
		if natObserved(fd, dst, 150*time.Millisecond) {
			t.Fatal("NAT bypassed source authorization")
		}
	}
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}}); err != nil {
		t.Fatal(err)
	}
	if err = dev.WritePacket(nativeEcho("198.19.0.2", "198.18.50.2")); err != nil {
		t.Fatal(err)
	}
	if natObserved(fd, "198.18.50.2", 150*time.Millisecond) {
		t.Fatal("revoked NAT flow forwarded")
	}
	if err = dev.Close(); err != nil {
		t.Fatal(err)
	}
	// An externally changed NAT table must be retained, with the traffic gate
	// already closed. Reopening the ledger must permit a safe retry, not forget
	// translations or delete the external object.
	var changed NATSpec
	for _, resource := range r.Resources {
		if resource.Kind == NAT {
			json.Unmarshal(resource.Spec, &changed)
		}
	}
	if _, err = l.nftRun(ctx, []byte("add chain inet "+natTable(changed)+" external\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err == nil {
		t.Fatal("externally modified NAT table deleted")
	}
	if exists, err := l.nftTableExists(ctx, natTable(changed)); err != nil || !exists {
		t.Fatal("modified NAT table lost", err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = Open(ledgerPath, l, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.nftRun(ctx, []byte("delete chain inet "+natTable(changed)+" external\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	for _, res := range r.Resources {
		if res.Kind == NAT {
			var n NATSpec
			json.Unmarshal(res.Spec, &n)
			flows, err := dumpOwnedConntrack(ctx, natLabel(n, s.Transaction))
			if err != nil || len(flows) != 0 {
				t.Fatal("NAT mappings leaked", len(flows), err)
			}
		}
	}
}

func natTCP(src, dst string, sp, dp uint16, seq, ack uint32, flags byte) []byte {
	b := providerUDP(src, dst, sp, dp)
	h := 20
	if b[0]>>4 == 6 {
		h = 40
	}
	b = append(b[:h:h], make([]byte, 20)...)
	if h == 20 {
		b[9] = 6
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[10] = 0
		b[11] = 0
		binary.BigEndian.PutUint16(b[10:12], nativeChecksum(b[:h]))
	} else {
		b[6] = 6
		binary.BigEndian.PutUint16(b[4:6], 20)
	}
	binary.BigEndian.PutUint16(b[h:h+2], sp)
	binary.BigEndian.PutUint16(b[h+2:h+4], dp)
	binary.BigEndian.PutUint32(b[h+4:h+8], seq)
	binary.BigEndian.PutUint32(b[h+8:h+12], ack)
	b[h+12] = 0x50
	b[h+13] = flags
	binary.BigEndian.PutUint16(b[h+14:h+16], 65535)
	binary.BigEndian.PutUint16(b[h+16:h+18], packet.TransportChecksum(b, h))
	return b
}

func natObserved(fd int, destination string, timeout time.Duration) bool {
	until := time.Now().Add(timeout)
	for time.Now().Before(until) {
		unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 20)
		b := make([]byte, 4096)
		n, _, err := unix.Recvfrom(fd, b, 0)
		if err != nil || n < 14 {
			continue
		}
		f, ok := packet.ParseNative(b[14:n])
		if ok && f.Destination.String() == destination {
			return true
		}
	}
	return false
}
