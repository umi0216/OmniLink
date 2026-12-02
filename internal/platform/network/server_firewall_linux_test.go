//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestServerFirewallKernelTransactionAndTraffic(t *testing.T) {
	if !hostPrivateTest(t) {
		return
	}
	ctx := context.Background()
	d, e := newLinuxServerFirewall()
	if e != nil {
		t.Fatal(e)
	}
	d.linux.ip, _ = exec.LookPath("ip")
	l := d.linux
	command := func(args ...string) {
		t.Helper()
		if _, e := l.run(ctx, args...); e != nil {
			t.Fatal(e)
		}
	}
	command("link", "add", "eth0", "type", "veth", "peer", "name", "peer0")
	command("link", "set", "eth0", "up")
	command("link", "set", "peer0", "up")
	command("address", "add", "192.0.2.1/24", "dev", "eth0")
	command("-6", "address", "add", "2001:db8::1/64", "dev", "eth0", "nodad")
	peer, _ := net.InterfaceByName("peer0")
	for _, addr := range []string{"192.0.2.20", "192.0.2.21", "2001:db8::20", "2001:db8::21"} {
		command("neigh", "add", addr, "lladdr", peer.HardwareAddr.String(), "dev", "eth0", "nud", "permanent")
	}
	if _, e = l.nftRun(ctx, []byte("add table inet unrelated\n"), "-f", "-"); e != nil {
		t.Fatal(e)
	}
	original, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", "unrelated")
	dir := filepath.Join(t.TempDir(), "ledger")
	m, e := OpenServerFirewall(dir, d, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	command("link", "add", "wan0", "type", "veth", "peer", "name", "remote0")
	command("link", "set", "wan0", "up")
	command("link", "set", "remote0", "up")
	command("address", "add", "198.51.100.1/24", "dev", "wan0")
	command("-6", "address", "add", "2001:db8:1::1/64", "dev", "wan0", "nodad")
	remote, _ := net.InterfaceByName("remote0")
	for _, addr := range []string{"198.51.100.2", "2001:db8:1::2"} {
		command("neigh", "add", addr, "lladdr", remote.HardwareAddr.String(), "dev", "wan0", "nud", "permanent")
	}
	if e = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1"), 0600); e != nil {
		t.Fatal(e)
	}
	p := serverPolicy()
	p.Rules = append(p.Rules, ServerFirewallRule{ID: "icmp4", Enabled: true, Direction: "input", Family: "ipv4", Protocol: "icmp", Source: "192.0.2.20/32", InInterface: "eth0", Action: "accept"}, ServerFirewallRule{ID: "icmp6", Enabled: true, Direction: "input", Family: "ipv6", Protocol: "icmp", Source: "2001:db8::20/128", InInterface: "eth0", Action: "accept"})
	p.Forward = "drop"
	p.Rules = append(p.Rules,
		ServerFirewallRule{ID: "forward4", Enabled: true, Direction: "forward", Family: "ipv4", Protocol: "icmp", Source: "192.0.2.20/32", Destination: "198.51.100.0/24", InInterface: "eth0", OutInterface: "wan0", Action: "accept"},
		ServerFirewallRule{ID: "forward6", Enabled: true, Direction: "forward", Family: "ipv6", Protocol: "icmp", Source: "2001:db8::20/128", Destination: "2001:db8:1::/64", InInterface: "eth0", OutInterface: "wan0", Action: "accept"},
		ServerFirewallRule{ID: "output-deny", Enabled: true, Direction: "output", Family: "ipv4", Protocol: "udp", Destination: "198.51.100.2/32", Ports: []string{"9001"}, Action: "drop"},
		ServerFirewallRule{ID: "output-allow", Enabled: true, Direction: "output", Family: "ipv4", Protocol: "udp", Destination: "198.51.100.2/32", Ports: []string{"9000-9002"}, Action: "accept"})
	p.Output = "drop"
	s := serverTrial(t, m, p)
	if _, e = m.Confirm(ctx, s.Pending.Next.Token); e != nil {
		actual, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", serverFirewallTable)
		expected, _ := json.Marshal(serverFirewallObjects(s.Pending.Next))
		t.Fatalf("%v\nactual %s\nexpected %s", e, actual, expected)
	}
	fd := siteRawSocket(t, "peer0")
	for _, family := range []struct{ good, bad, target string }{{"192.0.2.20", "192.0.2.21", "192.0.2.1"}, {"2001:db8::20", "2001:db8::21", "2001:db8::1"}} {
		siteInject(t, fd, "peer0", "eth0", nativeEcho(family.good, family.target))
		if !siteReceived(fd, family.target, family.good, time.Second) {
			t.Fatal("authorized host input lost", family.good)
		}
		siteInject(t, fd, "peer0", "eth0", nativeEcho(family.bad, family.target))
		if siteReceived(fd, family.target, family.bad, 150*time.Millisecond) {
			t.Fatal("unauthorized host input admitted", family.bad)
		}
	}
	// Check actual TCP SYN replies for allowed and denied ports on both families.
	for _, v := range []struct{ network, source, target string }{{"tcp4", "192.0.2.20", "192.0.2.1"}, {"tcp6", "2001:db8::20", "2001:db8::1"}} {
		for _, port := range []uint16{8001, 8101} {
			listener, e := net.ListenTCP(v.network, &net.TCPAddr{IP: net.ParseIP(v.target), Port: int(port)})
			if e != nil {
				t.Fatal(e)
			}
			siteInject(t, fd, "peer0", "eth0", natTCP(v.source, v.target, 40000+port, port, 123, 0, 2))
			received := serverTransportSeen(fd, v.target, v.source, "tcp", 40000+port, 300*time.Millisecond)
			listener.Close()
			if received != (port == 8001) {
				t.Fatal("TCP port filter mismatch", v.network, port, received)
			}
		}
	}
	remoteFD := siteRawSocket(t, "remote0")
	for _, v := range []struct{ good, bad, target string }{{"192.0.2.20", "192.0.2.21", "198.51.100.2"}, {"2001:db8::20", "2001:db8::21", "2001:db8:1::2"}} {
		siteInject(t, fd, "peer0", "eth0", nativeEcho(v.good, v.target))
		if !siteReceived(remoteFD, v.good, v.target, time.Second) {
			t.Fatal("allowed forwarding lost", v.good)
		}
		siteInject(t, fd, "peer0", "eth0", nativeEcho(v.bad, v.target))
		if siteReceived(remoteFD, v.bad, v.target, 150*time.Millisecond) {
			t.Fatal("forbidden forwarding admitted", v.bad)
		}
	}
	for _, port := range []int{9000, 9001} {
		conn, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: port})
		if e != nil {
			t.Fatal(e)
		}
		_, e = conn.Write([]byte("proof"))
		conn.Close()
		if port == 9000 && e != nil {
			t.Fatal(e)
		}
		received := serverTransportSeen(remoteFD, "198.51.100.1", "198.51.100.2", "udp", uint16(port), 200*time.Millisecond)
		if received != (port == 9000) {
			t.Fatal("UDP output filtering mismatch", port, received)
		}
	}
	// Explicit deny precedes established/related, including an existing ICMP flow.
	p.Rules[1].Action = "drop"
	s = serverTrial(t, m, p)
	siteInject(t, fd, "peer0", "eth0", nativeEcho("192.0.2.20", "192.0.2.1"))
	if siteReceived(fd, "192.0.2.1", "192.0.2.20", 150*time.Millisecond) {
		t.Fatal("established flow bypassed explicit deny")
	}
	if _, e = m.Rollback(ctx, s.Pending.Next.Token); e != nil {
		t.Fatal(e)
	}
	siteInject(t, fd, "peer0", "eth0", nativeEcho("192.0.2.20", "192.0.2.1"))
	if !siteReceived(fd, "192.0.2.1", "192.0.2.20", time.Second) {
		t.Fatal("rollback did not restore actual traffic")
	}
	// Startup restores committed rules after a simulated host reboot.
	m.Close()
	if _, e = l.nftRun(ctx, []byte("delete table inet "+serverFirewallTable+"\n"), "-f", "-"); e != nil {
		t.Fatal(e)
	}
	m, e = OpenServerFirewall(dir, d, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Reconcile(ctx, true); e != nil {
		t.Fatal(e)
	}
	// Preserve foreign changes instead of flushing the system ruleset.
	if _, e = l.nftRun(ctx, []byte("add rule inet "+serverFirewallTable+" input counter\n"), "-f", "-"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Plan(ctx, ServerFirewallDraft{Revision: m.Status(ctx).Revision, Policy: p}); e == nil {
		t.Fatal("external edits overwritten")
	}
	after, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", "unrelated")
	a, _ := canonicalNFT(original, nil)
	b, _ := canonicalNFT(after, nil)
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if string(aa) != string(bb) {
		t.Fatal("unrelated table changed")
	}
}

// Kernel-generated veth frames may carry CHECKSUM_PARTIAL at AF_PACKET. Observe
// their addresses/ports and SYN-ACK flags without mistaking offload for a drop.
func serverTransportSeen(fd int, source, destination, protocol string, port uint16, timeout time.Duration) bool {
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 20)
		buf := make([]byte, 4096)
		n, _, e := unix.Recvfrom(fd, buf, 0)
		if e != nil || n < 42 {
			continue
		}
		b := buf[14:n]
		var src, dst net.IP
		var proto byte
		var h int
		if b[0]>>4 == 4 {
			h = int(b[0]&15) * 4
			src = net.IP(b[12:16])
			dst = net.IP(b[16:20])
			proto = b[9]
		} else if b[0]>>4 == 6 && len(b) >= 48 {
			h = 40
			src = net.IP(b[8:24])
			dst = net.IP(b[24:40])
			proto = b[6]
		} else {
			continue
		}
		if h+8 > len(b) || src.String() != source || dst.String() != destination || binary.BigEndian.Uint16(b[h+2:h+4]) != port {
			continue
		}
		if protocol == "tcp" && proto == 6 && h+20 <= len(b) && b[h+13]&0x12 == 0x12 {
			return true
		}
		if protocol == "udp" && proto == 17 && string(b[h+8:]) == "proof" {
			return true
		}
	}
	return false
}
