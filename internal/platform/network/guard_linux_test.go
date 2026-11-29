//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func guardedRequest(t *testing.T) Request {
	r := dualStackRequest(t)
	r.KernelGuard = true
	g := resourceSpec(t, Firewall, "guard", GuardSpec{Interface: "ol-check", Sources: []string{"198.18.99.2/32", "fd42:40::2/128"}, Destinations: []string{"198.19.0.0/24", "fd42:41::/64"}, Networks: []string{"tcp", "udp"}, Ports: []uint16{8080, 8081}})
	r.Resources = append(r.Resources[:1], append([]Resource{g}, r.Resources[1:]...)...)
	return r
}
func TestKernelGuardNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_GUARD_NAMESPACE") != "1" {
		if e := exec.Command("unshare", "-Urn", "true").Run(); e != nil {
			t.Skip("user/network namespaces unavailable")
		}
		if _, e := exec.LookPath("nft"); e != nil {
			t.Skip("nft unavailable")
		}
		exe, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestKernelGuardNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_GUARD_NAMESPACE=1")
		if data, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%v\n%s", e, data)
		} else {
			t.Log(string(data))
		}
		return
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 0, ip: ip}
	if e := l.EnableKernelGuard(); e != nil {
		t.Fatal(e)
	}
	m, e := Open(filepath.Join(t.TempDir(), "journal"), l, 10*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	r := guardedRequest(t)
	p := txnPlan(t, m, r)
	s := txnApply(t, m, p)
	if e = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "ruleset")
		t.Fatalf("%v\n%s", e, dump)
	}
	guardTraffic(t, m, l, r, s)
	if e = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	dump, e := l.nftRun(ctx, nil, "-j", "list", "ruleset")
	if e != nil || strings.Contains(string(dump), "omnilink_g_") {
		t.Fatal("leaked policy", string(dump), e)
	}
	// A helper restart verifies owned state but never renews its kernel lease.
	s = txnApply(t, m, txnPlan(t, m, r))
	if _, e = m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	if e = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(8 * time.Second)}); e != nil {
		t.Fatal(e)
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	m, e = Open(maybeJournal(m), l, 10*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Reconcile(ctx, true); e != nil {
		t.Fatal(e)
	}
	time.Sleep(6 * time.Second)
	guarded, _ := DecodeGuard(r.Resources[1])
	dump, e = l.nftRun(ctx, nil, "-j", "list", "set", "inet", guardTable(guarded), "live")
	if e != nil || strings.Contains(string(dump), `"elem"`) {
		t.Fatal("restart extended expired permission", string(dump), e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	// All-port UDP scope and multi-prefix sets use the same verified compiler.
	allPorts := guardedRequest(t)
	gAll, _ := DecodeGuard(allPorts.Resources[1])
	gAll.Ports = nil
	gAll.Sources = append(gAll.Sources, "198.18.98.0/24")
	allPorts.Resources[1] = resourceSpec(t, Firewall, "guard", gAll)
	s = txnApply(t, m, txnPlan(t, m, allPorts))
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	// An alien rule must not be deleted under an ownership comment.
	s = txnApply(t, m, txnPlan(t, m, r))
	g, _ := DecodeGuard(r.Resources[1])
	table := guardTable(g)
	if _, e = l.nftRun(ctx, []byte("add rule inet "+table+" outbound counter\n"), "-f", "-"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e == nil {
		t.Fatal("removed modified guard")
	}
	var state struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	dump, _ = l.nftRun(ctx, nil, "-j", "list", "ruleset")
	json.Unmarshal(dump, &state)
	t.Log("owned policy lifecycle, timed lease, and external modification refusal passed")
}

func guardTraffic(t *testing.T, m *Transactions, l *Linux, r Request, s Status) {
	t.Helper()
	ctx := context.Background()
	fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	req, _ := unix.NewIfreq("ol-check")
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if e = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); e != nil {
		t.Fatal(e)
	}
	command := func(args ...string) {
		if _, e := l.run(ctx, args...); e != nil {
			t.Fatal(e)
		}
	}
	command("link", "set", "lo", "up")
	command("route", "add", "198.19.0.0/24", "dev", "ol-check")
	command("-6", "route", "add", "fd42:41::/64", "dev", "ol-check")
	defer command("route", "del", "198.19.0.0/24", "dev", "ol-check")
	defer command("-6", "route", "del", "fd42:41::/64", "dev", "ol-check")
	readPacket := func(want bool) []byte {
		t.Helper()
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(fds, 350)
		if e != nil {
			t.Fatal(e)
		}
		if n == 0 {
			if want {
				t.Fatal("permitted packet blocked")
			}
			return nil
		}
		buf := make([]byte, 1500)
		n, e = unix.Read(fd, buf)
		if e != nil {
			t.Fatal(e)
		}
		if !want {
			t.Fatalf("denied packet passed: %x", buf[:n])
		}
		return buf[:n]
	}
	bind := func(source string) *net.UDPConn {
		c, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(source)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	send := func(c *net.UDPConn, dest string, port int) {
		t.Helper()
		if _, e := c.WriteToUDP([]byte("guard-proof"), &net.UDPAddr{IP: net.ParseIP(dest), Port: port}); e != nil && !errors.Is(e, unix.EPERM) {
			t.Fatal(e)
		}
	}
	reply := func(p []byte) []byte {
		p = append([]byte(nil), p...)
		h := 20
		if p[0]>>4 == 6 {
			h = 40
			a := append([]byte(nil), p[8:24]...)
			copy(p[8:24], p[24:40])
			copy(p[24:40], a)
		} else {
			a := append([]byte(nil), p[12:16]...)
			copy(p[12:16], p[16:20])
			copy(p[16:20], a)
		}
		a, b := p[h], p[h+1]
		p[h], p[h+1] = p[h+2], p[h+3]
		p[h+2], p[h+3] = a, b
		p[h+6], p[h+7] = 0, 0
		sum := packet.TransportChecksum(p, h)
		if sum == 0 {
			sum = 65535
		}
		binary.BigEndian.PutUint16(p[h+6:h+8], sum)
		return p
	}
	recv := func(c *net.UDPConn, want bool) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
		buf := make([]byte, 64)
		n, _, e := c.ReadFromUDP(buf)
		if want && (e != nil || string(buf[:n]) != "guard-proof") {
			t.Fatal("reply blocked", e)
		}
		if !want && e == nil {
			t.Fatal("unsolicited or expired reply allowed")
		}
	}
	lease := func(d time.Duration) {
		t.Helper()
		u := time.Time{}
		if d > 0 {
			u = time.Now().Add(d)
		}
		if e := m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: u}); e != nil {
			t.Fatal(e)
		}
	}
	a, b := bind("198.18.99.2"), bind("fd42:40::2")
	lease(15 * time.Second)
	var prior []byte
	for _, pair := range []struct {
		c   *net.UDPConn
		dst string
	}{{a, "198.19.0.1"}, {b, "fd42:41::1"}} {
		send(pair.c, pair.dst, 8080)
		p := readPacket(true)
		p = reply(p)
		if _, e = unix.Write(fd, p); e != nil {
			t.Fatal(e)
		}
		recv(pair.c, true)
		prior = p
		send(pair.c, pair.dst, 8082)
		readPacket(false)
	}
	// A configured but unauthorized source must still be rejected by the kernel.
	command("address", "add", "198.18.99.9/32", "dev", "lo")
	spoof := bind("198.18.99.9")
	send(spoof, "198.19.0.1", 8080)
	readPacket(false)
	command("address", "del", "198.18.99.9/32", "dev", "lo")
	// Reverse traffic with an otherwise valid tuple requires conntrack reply state.
	forged := append([]byte(nil), prior...)
	binary.BigEndian.PutUint16(forged[40:42], 8081)
	forged[46], forged[47] = 0, 0
	binary.BigEndian.PutUint16(forged[46:48], packet.TransportChecksum(forged, 40))
	unix.Write(fd, forged)
	recv(b, false)
	// No goroutine/helper activity is needed to expire permission in the kernel.
	lease(8 * time.Second)
	time.Sleep(6 * time.Second)
	send(a, "198.19.0.1", 8080)
	readPacket(false)
	unix.Write(fd, prior)
	recv(b, false)
	fresh := bind("198.18.99.2")
	send(fresh, "198.19.0.1", 8080)
	readPacket(false)
	lease(15 * time.Second)
	send(a, "198.19.0.1", 8080)
	readPacket(true)
	lease(0)
	send(a, "198.19.0.1", 8080)
	readPacket(false)
	t.Log("real dual-stack UDP, source/port spoofing, unsolicited reply, expiry of existing/new traffic and explicit revocation passed")
}

func maybeJournal(m *Transactions) string { return filepath.Dir(m.path) }

// Provider packets enter the TUN, reach the real host UDP stack, and replies
// leave the TUN unchanged. No userspace TCP/UDP target connection is created.
func TestProviderGuardNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_PROVIDER_NAMESPACE") != "1" {
		if e := exec.Command("unshare", "-Urn", "true").Run(); e != nil {
			t.Skip("user/network namespaces unavailable")
		}
		if _, e := exec.LookPath("nft"); e != nil {
			t.Skip("nft unavailable")
		}
		exe, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestProviderGuardNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_PROVIDER_NAMESPACE=1")
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%v\n%s", e, b)
		} else {
			t.Log(string(b))
		}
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
	g, _ := DecodeGuard(r.Resources[1])
	g.Direction = "provider"
	g.Sources, g.Destinations = g.Destinations, g.Sources
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	p := txnPlan(t, m, r)
	s := txnApply(t, m, p)
	lease := func(d time.Duration) {
		t.Helper()
		until := time.Time{}
		if d > 0 {
			until = time.Now().Add(d)
		}
		if e := m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: until}); e != nil {
			t.Fatal(e)
		}
	}
	lease(15 * time.Second)
	if _, e = m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	req, _ := unix.NewIfreq("ol-check")
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if e = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); e != nil {
		t.Fatal(e)
	}
	command := func(args ...string) {
		t.Helper()
		if _, e := l.run(ctx, args...); e != nil {
			t.Fatal(e)
		}
	}
	command("link", "set", "lo", "up")
	// Test process is UID 0, matching the test driver's transport bypass. The
	// namespace's main return routes therefore emulate unrelated host applications.
	command("route", "add", "198.19.0.0/24", "dev", "ol-check")
	command("-6", "route", "add", "fd42:41::/64", "dev", "ol-check")

	read := func(want bool) []byte {
		t.Helper()
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(poll, 300)
		if e != nil {
			t.Fatal(e)
		}
		if n == 0 {
			if want {
				t.Fatal("provider reply missing")
			}
			return nil
		}
		b := make([]byte, 1500)
		n, e = unix.Read(fd, b)
		if e != nil {
			t.Fatal(e)
		}
		if !want {
			t.Fatalf("unsolicited provider packet escaped: %x", b[:n])
		}
		return b[:n]
	}
	inject := func(source, dest string, sport, dport uint16) {
		t.Helper()
		b := providerUDP(source, dest, sport, dport)
		if _, e := unix.Write(fd, b); e != nil {
			t.Fatal(e)
		}
	}
	for _, pair := range [][2]string{{"198.19.0.1", "198.18.99.2"}, {"fd42:41::1", "fd42:40::2"}} {
		lease(15 * time.Second)
		c, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(pair[1]), Port: 8080})
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		receive := func(want bool) *net.UDPAddr {
			t.Helper()
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			b := make([]byte, 100)
			_, peer, e := c.ReadFromUDP(b)
			if want && e != nil {
				t.Fatal("authorized native request blocked", e)
			}
			if !want && e == nil {
				t.Fatal("unauthorized provider request delivered")
			}
			return peer
		}
		inject(pair[0], pair[1], 42000, 8080)
		peer := receive(true)
		if peer.IP.String() != pair[0] {
			t.Fatal("source rewritten", peer)
		}
		if _, e = c.WriteToUDP([]byte("native-reply"), peer); e != nil {
			t.Fatal(e)
		}
		b := read(true)
		f, ok := packet.ParseFlow(b)
		if !ok || f.Source.String() != pair[1] || f.Destination.String() != pair[0] {
			t.Fatal("incorrect native return", f)
		}
		// Same authorized subnet, different source and flow, same session/interface.
		second := pair[0][:len(pair[0])-1] + "2"
		inject(second, pair[1], 42001, 8080)
		receive(true)
		spoof := "198.20.0.1"
		if strings.Contains(pair[0], ":") {
			spoof = "fd42:42::1"
		}
		inject(spoof, pair[1], 42000, 8080)
		receive(false)
		blocked, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(pair[1]), Port: 8082})
		if e != nil {
			t.Fatal(e)
		}
		inject(pair[0], pair[1], 42000, 8082)
		blocked.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, _, e = blocked.ReadFromUDP(make([]byte, 100)); e == nil {
			t.Fatal("provider target port bypass")
		}
		blocked.Close()
		// Provider cannot initiate even with allowed addresses and source port.
		_, e = c.WriteToUDP([]byte("unsolicited"), &net.UDPAddr{IP: peer.IP, Port: 42002})
		if e != nil && !errors.Is(e, unix.EPERM) {
			t.Fatal(e)
		}
		read(false)
		lease(0)
		inject(pair[0], pair[1], 42000, 8080)
		receive(false)
		_, e = c.WriteToUDP([]byte("revoked"), peer)
		if e != nil && !errors.Is(e, unix.EPERM) {
			t.Fatal(e)
		}
		read(false)
		lease(6 * time.Second)
		time.Sleep(4 * time.Second)
		inject(pair[0], pair[1], 42003, 8080)
		receive(false)
	}
	unix.Close(fd)
	fd = -1
	command("route", "del", "198.19.0.0/24", "dev", "ol-check")
	command("-6", "route", "del", "fd42:41::/64", "dev", "ol-check")
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	t.Log("provider native dual-stack delivery, multiple sources, preserved IPs, reply-only return, revocation, kernel expiry and cleanup passed")
}
func providerUDP(source, dest string, sport, dport uint16) []byte {
	src, dst := net.ParseIP(source), net.ParseIP(dest)
	h := 20
	if src.To4() == nil {
		h = 40
	}
	b := make([]byte, h+8+5)
	copy(b[h+8:], "proof")
	if h == 20 {
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[8] = 64
		b[9] = 17
		copy(b[12:16], src.To4())
		copy(b[16:20], dst.To4())
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	} else {
		b[0] = 0x60
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		b[6] = 17
		b[7] = 64
		copy(b[8:24], src.To16())
		copy(b[24:40], dst.To16())
	}
	binary.BigEndian.PutUint16(b[h:h+2], sport)
	binary.BigEndian.PutUint16(b[h+2:h+4], dport)
	binary.BigEndian.PutUint16(b[h+4:h+6], uint16(len(b)-h))
	sum := packet.TransportChecksum(b, h)
	if sum == 0 {
		sum = 65535
	}
	binary.BigEndian.PutUint16(b[h+6:h+8], sum)
	return b
}
func TestProviderReturnRoutesRequired(t *testing.T) {
	l := &Linux{nft: "nft"}
	r := guardedRequest(t)
	g, _ := DecodeGuard(r.Resources[1])
	g.Direction = "provider"
	g.Sources, g.Destinations = g.Destinations, g.Sources
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	if e := l.Validate(r); e != nil {
		t.Fatal(e)
	}
	g.Sources = append(g.Sources, "198.20.0.0/24")
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	if e := l.Validate(r); e == nil {
		t.Fatal("provider missing return route accepted")
	}
	g.Direction = "unknown"
	if ValidateGuard(g) == nil {
		t.Fatal("unknown direction")
	}
}
