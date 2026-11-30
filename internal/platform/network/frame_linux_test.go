//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"encoding/json"

	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"stunturn/internal/platform/tap"
	"stunturn/internal/transport/frame"
	"testing"
	"time"
)

func TestFrameKernelGateLeaseAndOwnership(t *testing.T) {
	if os.Getenv("OMNILINK_FRAME_KERNEL_TEST") != "1" {
		t.Skip("isolated root frame acceptance")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if self == "" || self == host {
		t.Fatal("private network namespace required")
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
	iface := InterfaceSpec{Name: "ol-frame", MTU: 1280, MAC: "02:00:00:00:00:01", Addresses: []string{"198.18.99.1/32", "fd42:99::1/128"}}
	gate := GuardSpec{Interface: iface.Name, Frame: &FrameGate{LocalMAC: iface.MAC, RemoteMACs: []string{"02:00:00:00:00:02"}}}
	r := Request{Owner: Owner{Network: "frame-test", Node: "node", Binding: "frame"}, Revision: "v1", Mesh: true, KernelGuard: true, Resources: []Resource{resourceSpec(t, TAP, "interface", iface), resourceSpec(t, Firewall, "gate", gate)}}
	routes := RouteSpec{Table: 24560}
	for i, dst := range []string{"198.18.99.2/32", "fd42:99::2/128"} {
		routes.Routes = append(routes.Routes, RouteEntry{Destination: dst, Interface: iface.Name, Source: strings.Split(iface.Addresses[i], "/")[0], Metric: 100}, RouteEntry{Destination: dst, Blackhole: true, Metric: 200})
	}
	r.Resources = append(r.Resources, resourceSpec(t, Route, "routes", routes))
	for i, dst := range []string{"198.18.99.2/32", "fd42:99::2/128"} {
		r.Resources = append(r.Resources, resourceSpec(t, Rule, "rule"+string(rune('a'+i)), RuleSpec{Mesh: true, Table: 24560, Priority: 24560 + i, Destination: dst}))
	}
	s, e := m.Apply(ctx, txnPlan(t, m, r))
	if e != nil {
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "ruleset")
		expected, _ := json.Marshal(frameGateObjects(gate, s.Transaction))
		t.Fatalf("apply: %v\nactual: %s\nexpected: %s", e, dump, expected)
	}
	if _, e = m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "ruleset")
		t.Fatalf("%v\n%s", e, dump)
	}
	dev, e := tap.Open(iface.Name)
	if e != nil {
		t.Fatal(e)
	}
	defer dev.Close()
	for _, ipaddr := range []string{"198.18.99.2", "fd42:99::2"} {
		if _, e = l.run(ctx, "neigh", "add", ipaddr, "lladdr", "02:00:00:00:00:02", "nud", "permanent", "dev", iface.Name); e != nil {
			t.Fatal(e)
		}
	}
	incoming := make(chan []byte, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			b, e := dev.ReadFrame()
			if e != nil {
				return
			}
			select {
			case incoming <- b:
			default:
			}
		}
	}()
	defer func() { dev.Close(); <-done }()
	inject := func(v6, forged, want bool) {
		t.Helper()
		src, dst := "198.18.99.2", "198.18.99.1"
		kind := uint16(0x0800)
		if v6 {
			src, dst = "fd42:99::2", "fd42:99::1"
			kind = 0x86dd
		}
		p := nativeEcho(src, dst)
		b := make([]byte, 14+len(p))
		copy(b[:6], []byte{2, 0, 0, 0, 0, 1})
		copy(b[6:12], []byte{2, 0, 0, 0, 0, 2})
		if forged {
			b[11] = 3
		}
		binary.BigEndian.PutUint16(b[12:14], kind)
		copy(b[14:], p)
		if e := dev.WriteFrame(b); e != nil {
			t.Fatal(e)
		}
		select {
		case reply := <-incoming:
			if !want {
				t.Fatal("kernel frame gate leaked")
			}
			f, ok := frame.Parse(reply)
			if !ok || f.Source != (frame.MAC{2, 0, 0, 0, 0, 1}) || f.Destination != (frame.MAC{2, 0, 0, 0, 0, 2}) {
				t.Fatal("Ethernet ownership changed")
			}
		case <-time.After(250 * time.Millisecond):
			if want {
				t.Fatal("authorized frame response missing")
			}
		}
	}
	inject(false, false, false)
	inject(true, false, false)
	lease := GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}
	if e = m.Renew(ctx, lease); e != nil {
		t.Fatal(e)
	}
	inject(false, false, true)
	inject(true, false, true)
	inject(false, true, false)
	inject(true, true, false)
	lease.Until = time.Time{}
	if e = m.Renew(ctx, lease); e != nil {
		t.Fatal(e)
	}
	inject(false, false, false)
	inject(true, false, false)
	lease.Until = time.Now().Add(5 * time.Second)
	if e = m.Renew(ctx, lease); e != nil {
		t.Fatal(e)
	}
	inject(false, false, true)
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	m, e = Open(filepath.Dir(m.path), l, 10*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Reconcile(ctx, true); e != nil {
		t.Fatal(e)
	}
	time.Sleep(3 * time.Second)
	inject(false, false, false)
	inject(true, false, false)
	dev.Close()
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	dump, e := l.nftRun(ctx, nil, "-j", "list", "ruleset")
	if e != nil || strings.Contains(string(dump), "omnilink_g_") {
		t.Fatal("frame gate leaked", e)
	}
	if _, e = l.run(ctx, "link", "show", "dev", iface.Name); e == nil {
		t.Fatal("TAP leaked")
	}
}
