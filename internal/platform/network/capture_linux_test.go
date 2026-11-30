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

func captureRequest(t *testing.T) Request {
	r := guardedRequest(t)
	r.Capture = &CaptureSpec{Bypass: []string{"198.18.100.7/32", "fd42:100::7/128"}}
	g, _ := DecodeGuard(r.Resources[1])
	g.Capture = r.Capture
	g.PublicOnly = true
	g.Destinations = []string{"0.0.0.0/0", "::/0"}
	g.Ports = nil
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	r.Resources[2] = resourceSpec(t, Route, "routes", RouteSpec{Table: 20300, Routes: []RouteEntry{
		{Destination: "0.0.0.0/0", Interface: "ol-check", Source: "198.18.99.2", Metric: 10}, {Destination: "0.0.0.0/0", Blackhole: true, Metric: 32760},
		{Destination: "::/0", Interface: "ol-check", Source: "fd42:40::2", Metric: 10}, {Destination: "::/0", Blackhole: true, Metric: 32760},
	}})
	r.Resources = r.Resources[:3]
	priority := 29000
	for _, family := range []string{"ipv4", "ipv6"} {
		r.Resources = append(r.Resources, resourceSpec(t, Rule, family+"-service", RuleSpec{Family: family, BypassService: true, Table: 254, Priority: priority}))
		priority++
		for _, text := range CaptureRouteBypasses(r.Capture) {
			if familyOf(text) != family {
				continue
			}
			r.Resources = append(r.Resources, resourceSpec(t, Rule, text, RuleSpec{LocalOnly: true, BypassDestination: true, Destination: text, Table: 254, Priority: priority}))
			priority++
		}
		destination := "0.0.0.0/0"
		if family == "ipv6" {
			destination = "::/0"
		}
		r.Resources = append(r.Resources, resourceSpec(t, Rule, family+"-capture", RuleSpec{LocalOnly: true, Destination: destination, Table: 20300, Priority: priority}))
		priority++
	}
	return r
}

func TestDefaultCaptureValidation(t *testing.T) {
	l := &Linux{uid: 165535, nft: "nft", capture: true}
	if err := l.Validate(captureRequest(t)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(l.Keys(captureRequest(t)), "capture:local-default") {
		t.Fatal("competing default guards could be installed")
	}
	for name, change := range map[string]func(*Request){
		"missing intent": func(r *Request) { r.Capture = nil },
		"mesh":           func(r *Request) { r.Mesh = true },
		"no guard":       func(r *Request) { r.KernelGuard = false },
		"ipv6 leak":      func(r *Request) { r.Resources = r.Resources[:len(r.Resources)-1] },
		"default bypass": func(r *Request) { r.Capture.Bypass = append(r.Capture.Bypass, "0.0.0.0/0") },
		"service uid":    func(r *Request) { v := uint32(165535); r.Capture.UID = &v },
		"forwarded capture": func(r *Request) {
			s, _ := spec[RuleSpec](r.Resources[len(r.Resources)-1])
			s.LocalOnly = false
			r.Resources[len(r.Resources)-1] = resourceSpec(t, Rule, "bad", s)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := captureRequest(t)
			change(&r)
			if l.Validate(r) == nil {
				t.Fatal("unsafe capture accepted")
			}
		})
	}
	l.capture = false
	if l.Validate(captureRequest(t)) == nil {
		t.Fatal("helper opt-in bypassed")
	}
}

func TestDefaultCaptureNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_CAPTURE_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-n", "true").Run(); err != nil {
			t.Skip("requires root-owned isolated namespace for distinct service UID")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-n", exe, "-test.run=^TestDefaultCaptureNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_CAPTURE_NAMESPACE=1")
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
	// A second TUN is a deterministic physical-underlay sink. No host route,
	// namespace, interface or firewall outside this isolated namespace is touched.
	command("tuntap", "add", "dev", "underlay", "mode", "tun")
	command("link", "set", "dev", "underlay", "up")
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
		req, _ := unix.NewIfreq(name)
		req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
			t.Fatal(err)
		}
		opened[fd] = true
		t.Cleanup(func() {
			if opened[fd] {
				unix.Close(fd)
				delete(opened, fd)
			}
		})
		return fd
	}
	underlay := openTun("underlay")
	read := func(fd int, want string) {
		t.Helper()
		until := time.Now().Add(300 * time.Millisecond)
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
			if want == "" {
				t.Fatalf("leaked UDP: %s -> %s", p.Source, p.Destination)
			}
			if p.Destination.String() != want {
				t.Fatalf("unexpected target %s", p.Destination)
			}
			return
		}
		if want != "" {
			t.Fatalf("missing UDP to %s", want)
		}
	}
	send := func(target string) {
		t.Helper()
		c, err := net.DialTimeout("udp", net.JoinHostPort(target, "8080"), time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("capture-test"))
	}
	m, err := Open(filepath.Join(t.TempDir(), "ledger"), l, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := captureRequest(t)
	s, err := m.Apply(ctx, txnPlan(t, m, r))
	if err != nil {
		for _, family := range []string{"-4", "-6"} {
			b, _ := l.run(ctx, family, "-N", "-j", "rule", "show")
			t.Log(string(b))
		}
		g, _ := DecodeGuard(r.Resources[1])
		actual, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", guardTable(g))
		for _, txn := range m.state.Entries {
			want, _ := json.Marshal(nftObject{"nftables": guardObjects(g, txn.Token, l.uid)})
			w, _ := canonicalNFT(want, g.Interface)
			a, _ := canonicalNFT(actual, g.Interface)
			for k, rows := range w {
				if strings.Join(rows, "\n") != strings.Join(a[k], "\n") {
					t.Logf("%s expected %v actual %v", k, rows, a[k])
				}
			}
		}
		t.Fatal(err)
	}
	overlay := openTun("ol-check")
	if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		send(target)
		read(overlay, target)
		read(underlay, "")
	}
	for _, target := range []string{"10.1.2.3", "fd42:999::1", "2001:db8::1"} {
		send(target)
		read(overlay, "")
		read(underlay, "")
	}
	for _, target := range r.Capture.Bypass {
		a := strings.Split(target, "/")[0]
		send(a)
		read(underlay, a)
	}
	// Both the service identity and inbound management exceptions use main;
	// ordinary selected traffic has an owned default, not a changed main table.
	for _, family := range []string{"-4", "-6"} {
		target := "1.1.1.1"
		if family == "-6" {
			target = "2606:4700:4700::1111"
		}
		b, e := l.run(ctx, family, "-j", "route", "get", target, "uid", "165535")
		if e != nil {
			t.Fatal(e)
		}
		var rows []map[string]any
		json.Unmarshal(b, &rows)
		if len(rows) != 1 || rows[0]["dev"] != "underlay" {
			t.Fatal("service bypass", string(b))
		}
	}
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		send(target)
		read(overlay, "")
		read(underlay, "")
	}
	// Simulate loss of all PBR selection. The output guard must still reject
	// fallback onto the physical default. Restore exact rules before recovery.
	for _, res := range r.Resources {
		if res.Kind == Rule {
			rule, _ := spec[RuleSpec](res)
			if !rule.BypassService && !rule.BypassDestination {
				command(l.ruleArgs("del", rule)...)
			}
		}
	}
	for _, target := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		send(target)
		read(underlay, "")
	}
	for _, res := range r.Resources {
		if res.Kind == Rule {
			rule, _ := spec[RuleSpec](res)
			if !rule.BypassService && !rule.BypassDestination {
				command(l.ruleArgs("add", rule)...)
			}
		}
	}
	unix.Close(overlay)
	delete(opened, overlay)
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		send(target)
		read(underlay, target)
	}
	// Simulate host loss of kernel resources, retaining only the confirmed disk
	// journal. Startup may restore a closed guard, never data routes or a lease.
	s = txnApply(t, m, txnPlan(t, m, r))
	if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Dir(m.path)
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	for i := len(r.Resources) - 1; i >= 0; i-- {
		if err = l.Remove(ctx, r.Owner, s.Transaction, r.Resources[i]); err != nil {
			t.Fatal(err)
		}
	}
	m, err = Open(journal, l, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err = m.RestoreSafety(ctx); err != nil {
		t.Fatal(err)
	}
	if err = m.Reconcile(ctx, true); err == nil {
		t.Fatal("missing forwarding state was silently recreated")
	}
	links, err := l.links(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		if link.Name == "ol-check" {
			t.Fatal("startup recreated TUN")
		}
	}
	for _, target := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		send(target)
		read(underlay, "")
	}
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	t.Log("dual-stack capture, public scope, management/service bypass, revocation, route loss and exact cleanup passed")
}
