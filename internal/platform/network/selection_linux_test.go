//go:build linux

package network

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/transport/packet"
)

func TestDestinationSelectionNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_SELECTION_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-n", "true").Run(); err != nil {
			t.Skip("requires isolated root namespace with distinct service UID")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-n", exe, "-test.run=^TestDestinationSelectionNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_SELECTION_NAMESPACE=1")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 165535, ip: ip, capture: true}
	if err := l.EnableKernelGuard(); err != nil {
		t.Fatal(err)
	}
	command := func(args ...string) {
		t.Helper()
		if _, err := l.run(ctx, args...); err != nil {
			t.Fatal(err)
		}
	}
	command("link", "set", "lo", "up")
	command("tuntap", "add", "dev", "underlay", "mode", "tun")
	command("link", "set", "underlay", "up")
	command("address", "add", "198.18.100.1/32", "dev", "underlay")
	command("-6", "address", "add", "fd42:100::1/128", "dev", "underlay", "nodad")
	command("route", "add", "default", "dev", "underlay")
	command("-6", "route", "add", "default", "dev", "underlay")
	opened := map[int]bool{}
	openTun := func(name string) int {
		t.Helper()
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		opened[fd] = true
		t.Cleanup(func() {
			if opened[fd] {
				unix.Close(fd)
			}
		})
		req, _ := unix.NewIfreq(name)
		req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
			t.Fatal(err)
		}
		return fd
	}
	read := func(fd int, source string) {
		t.Helper()
		until := time.Now().Add(150 * time.Millisecond)
		for time.Now().Before(until) {
			unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 10)
			b := make([]byte, 2048)
			n, err := unix.Read(fd, b)
			if err != nil {
				continue
			}
			p, ok := packet.ParseNative(b[:n])
			if !ok || p.Network != "udp" {
				continue
			}
			if source == "" || p.Source.String() != source {
				t.Fatalf("unexpected packet source %s, want %s", p.Source, source)
			}
			return
		}
		if source != "" {
			t.Fatal("missing source", source)
		}
	}
	dial := func(target string) *net.UDPConn {
		t.Helper()
		c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(target), Port: 8080})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	underlay := openTun("underlay")
	dir := filepath.Join(t.TempDir(), "ledger")
	m, err := Open(dir, l, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	r := selectionRequest(t)
	s := txnApply(t, m, txnPlan(t, m, r))
	if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	peer := openTun("ol-check")
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err != nil {
		t.Fatal(err)
	}
	preexisting := []*net.UDPConn{dial("203.0.113.9"), dial("2001:db8::9")}
	initial := []AddressSelection{{"203.0.113.9", time.Now().Add(10 * time.Second)}, {"2001:db8::9", time.Now().Add(10 * time.Second)}}
	for i, c := range preexisting {
		c.Write([]byte("physical source before selection"))
		source := "198.18.100.1"
		if i == 1 {
			source = "fd42:100::1"
		}
		read(underlay, source)
	}
	if _, err = m.Select(ctx, SelectRequest{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Addresses: initial}); err != nil {
		t.Fatal(err)
	}
	for i, c := range preexisting {
		c.Write([]byte("physical source remains physical"))
		source := "198.18.100.1"
		virtual := "198.18.99.2"
		if i == 1 {
			source = "fd42:100::1"
			virtual = "fd42:40::2"
		}
		read(underlay, source)
		read(peer, "")
		c.Close()
		fresh := dial(initial[i].Address)
		fresh.Write([]byte("new unbound source selects overlay"))
		fresh.Close()
		read(peer, virtual)
		read(underlay, "")
	}
	m.now = func() time.Time { return initial[1].Until.Add(time.Second) }
	if err = m.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	m.now = time.Now
	dr := dependentCapture(t, r, s)
	g, _ := DecodeGuard(dr.Resources[1])
	g.PublicOnly = false
	dr.Resources[1] = resourceSpec(t, Firewall, dr.Resources[1].ID, g)
	ds := txnApply(t, m, txnPlan(t, m, dr))
	if _, err = m.Confirm(ctx, dr.Owner, ds.Transaction); err != nil {
		t.Fatal(err)
	}
	defaultExit := openTun("ol-default")
	for _, ref := range []TransactionRef{{r.Owner, s.Transaction}, {dr.Owner, ds.Transaction}} {
		if err = m.Renew(ctx, GuardLease{TransactionRef: ref, Until: time.Now().Add(MaxGuardLease)}); err != nil {
			t.Fatal(err)
		}
	}
	addresses := []AddressSelection{{"203.0.113.9", time.Now().Add(10 * time.Second)}, {"2001:db8::9", time.Now().Add(10 * time.Second)}}
	for i, a := range addresses {
		c := dial(a.Address)
		c.Write([]byte("default exit"))
		c.Close()
		source := "198.18.99.4"
		if i == 1 {
			source = "fd42:40::4"
		}
		read(defaultExit, source)
		read(underlay, "")
	}
	if _, err = m.Select(ctx, SelectRequest{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Addresses: addresses}); err != nil {
		t.Fatal(err)
	}
	// Restart from the persisted journal without recreating or extending rules.
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = Open(dir, l, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Reconcile(ctx, true); err != nil {
		t.Fatal(err)
	}
	connections := []*net.UDPConn{}
	for i, a := range addresses {
		c := dial(a.Address)
		connections = append(connections, c)
		c.Write([]byte("selected exit"))
		source := "198.18.99.2"
		if i == 1 {
			source = "fd42:40::2"
		}
		read(peer, source)
		read(defaultExit, "")
		read(underlay, "")
	}
	m.now = func() time.Time { return addresses[1].Until.Add(time.Second) }
	if err = m.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	for i, c := range connections {
		c.Write([]byte("existing flow after DNS expiry"))
		source := "198.18.99.2"
		other := "198.18.99.4"
		if i == 1 {
			source = "fd42:40::2"
			other = "fd42:40::4"
		}
		read(peer, source)
		read(defaultExit, "")
		read(underlay, "")
		fresh := dial(addresses[i].Address)
		fresh.Write([]byte("new flow uses default again"))
		fresh.Close()
		read(defaultExit, other)
		read(peer, "")
		read(underlay, "")
	}
	m.now = time.Now
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}}); err != nil {
		t.Fatal(err)
	}
	connections[0].Write([]byte("revoked selected flow"))
	read(peer, "")
	read(defaultExit, "")
	read(underlay, "")
	fresh := dial(addresses[0].Address)
	fresh.Write([]byte("default unaffected by peer revocation"))
	fresh.Close()
	read(defaultExit, "198.18.99.4")
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err == nil {
		t.Fatal("referenced source guard was removed")
	}
	unix.Close(defaultExit)
	delete(opened, defaultExit)
	if _, err = m.Recover(ctx, dr.Owner, ds.Transaction); err != nil {
		t.Fatal(err)
	}
	unix.Close(peer)
	delete(opened, peer)
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	fresh = dial(addresses[0].Address)
	fresh.Write([]byte("explicit recovery releases default"))
	fresh.Close()
	read(underlay, "198.18.100.1")
}
