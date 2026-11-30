//go:build linux

package network

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/transport/packet"
)

func sourceCaptureRequest(t *testing.T) Request {
	r := captureRequest(t)
	r.Capture = &CaptureSpec{Scope: "sources", Sources: []string{"198.18.99.2/32", "fd42:40::2/128"}}
	g, _ := DecodeGuard(r.Resources[1])
	g.Capture, g.PublicOnly = r.Capture, false
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	r.Resources = r.Resources[:3]
	for i, source := range r.Capture.Sources {
		destination := "0.0.0.0/0"
		if familyOf(source) == "ipv6" {
			destination = "::/0"
		}
		r.Resources = append(r.Resources, resourceSpec(t, Rule, source, RuleSpec{LocalOnly: true, Source: source, Destination: destination, Table: 20300, Priority: 20500 + i}))
	}
	return r
}

func TestSourceCaptureValidation(t *testing.T) {
	l := &Linux{uid: 165535, nft: "nft"}
	r := sourceCaptureRequest(t)
	if err := l.Validate(r); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(l.Keys(r), "capture:local-default") {
		t.Fatal("source-only intent claims the host default")
	}
	for name, change := range map[string]func(*Request){
		"missing source":     func(r *Request) { r.Resources = r.Resources[:4] },
		"no source gate":     func(r *Request) { r.Capture = nil },
		"foreign source":     func(r *Request) { r.Capture.Sources[0] = "198.18.99.3/32" },
		"whole subnet":       func(r *Request) { r.Capture.Sources[0] = "198.18.99.0/24" },
		"uid exception":      func(r *Request) { n := uint32(1000); r.Capture.UID = &n },
		"physical exception": func(r *Request) { r.Capture.Bypass = []string{"192.0.2.0/24"} },
		"default capture": func(r *Request) {
			s, _ := spec[RuleSpec](r.Resources[3])
			s.Source = ""
			r.Resources[3] = resourceSpec(t, Rule, "bad", s)
		},
		"nonlocal capture": func(r *Request) {
			s, _ := spec[RuleSpec](r.Resources[3])
			s.LocalOnly = false
			r.Resources[3] = resourceSpec(t, Rule, "bad", s)
		},
		"missing blackhole": func(r *Request) {
			s, _ := spec[RouteSpec](r.Resources[2])
			s.Routes = append(s.Routes[:1], s.Routes[2:]...)
			r.Resources[2] = resourceSpec(t, Route, "bad", s)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := sourceCaptureRequest(t)
			change(&r)
			if l.Validate(r) == nil {
				t.Fatal("unsafe source capture accepted")
			}
		})
	}
}

func TestSourceCaptureNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_SOURCE_CAPTURE_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
			t.Skip("isolated user/network namespace unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestSourceCaptureNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_SOURCE_CAPTURE_NAMESPACE=1")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 0, ip: ip}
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
	underlay := openTun("underlay")
	read := func(fd int, want string) {
		t.Helper()
		until := time.Now().Add(200 * time.Millisecond)
		for time.Now().Before(until) {
			unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 20)
			b := make([]byte, 2048)
			n, err := unix.Read(fd, b)
			if err != nil {
				continue
			}
			p, ok := packet.ParseNative(b[:n])
			if !ok || p.Network != "udp" {
				continue
			}
			if want == "" || p.Source.String() != want {
				t.Fatalf("unexpected source %s on fd %d", p.Source, fd)
			}
			return
		}
		if want != "" {
			t.Fatal("missing packet from", want)
		}
	}
	m, err := Open(filepath.Join(t.TempDir(), "ledger"), l, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := sourceCaptureRequest(t)
	s := txnApply(t, m, txnPlan(t, m, r))
	if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	overlay := openTun("ol-check")
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err != nil {
		t.Fatal(err)
	}
	// Independent bindings may retain independent sources concurrently. Neither
	// output guard may block or acquire the other interface's flows.
	r2 := sourceCaptureRequest(t)
	b, _ := json.Marshal(r2)
	text := strings.NewReplacer("ol-check", "ol-second", "198.18.99.2", "198.18.99.3", "fd42:40::2", "fd42:40::3", "20300", "20400", "20500", "20510", "20501", "20511").Replace(string(b))
	if err = json.Unmarshal([]byte(text), &r2); err != nil {
		t.Fatal(err)
	}
	r2.Owner.Binding = "second"
	s2 := txnApply(t, m, txnPlan(t, m, r2))
	if _, err = m.Confirm(ctx, r2.Owner, s2.Transaction); err != nil {
		t.Fatal(err)
	}
	second := openTun("ol-second")
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r2.Owner, s2.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][2]string{{"198.18.99.3", "203.0.113.9"}, {"fd42:40::3", "2001:db8::9"}} {
		c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(v[0])}, &net.UDPAddr{IP: net.ParseIP(v[1]), Port: 8080})
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("second binding"))
		c.Close()
		read(second, v[0])
		read(overlay, "")
		read(underlay, "")
	}
	for i, v := range [][3]string{{"198.18.99.2", "198.18.100.1", "203.0.113.9"}, {"fd42:40::2", "fd42:100::1", "2001:db8::9"}} {
		c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(v[0])}, &net.UDPAddr{IP: net.ParseIP(v[2]), Port: 8080})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write([]byte("bound virtual source"))
		read(overlay, v[0])
		read(underlay, "")
		// Simulate a lost selector, keeping the confirmed source protection. A
		// previously bound socket must never re-route onto the physical default.
		rule, _ := spec[RuleSpec](r.Resources[3+i])
		command(l.ruleArgs("del", rule)...)
		c.Write([]byte("missing source rule"))
		read(overlay, "")
		read(underlay, "")
		physical, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(v[1])}, &net.UDPAddr{IP: net.ParseIP(v[2]), Port: 8080})
		if err != nil {
			t.Fatal(err)
		}
		physical.Write([]byte("physical traffic unaffected"))
		physical.Close()
		read(underlay, v[1])
		read(overlay, "")
		command(l.ruleArgs("add", rule)...)
		c.Write([]byte("source route restored"))
		read(overlay, v[0])
		read(underlay, "")
	}
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}}); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("198.18.99.2")}, &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("revoked"))
	c.Close()
	read(overlay, "")
	read(underlay, "")
	unix.Close(overlay)
	delete(opened, overlay)
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	unix.Close(second)
	delete(opened, second)
	if _, err = m.Recover(ctx, r2.Owner, s2.Transaction); err != nil {
		t.Fatal(err)
	}
}
