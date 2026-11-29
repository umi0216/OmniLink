//go:build linux

package network

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resourceSpec(t *testing.T, k Kind, id string, v any) Resource {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return Resource{Kind: k, ID: id, Spec: b}
}
func linuxRequest(t *testing.T) Request {
	return Request{Owner: Owner{Network: "test", Node: "node", Binding: "binding"}, Revision: "1", Resources: []Resource{
		resourceSpec(t, TUN, "device", InterfaceSpec{Name: "ol-check", MTU: 1200, Addresses: []string{"198.18.99.2/32"}}),
		resourceSpec(t, Route, "routes", RouteSpec{Table: 20300, Routes: []RouteEntry{{Destination: "198.19.0.0/24", Interface: "ol-check", Metric: 10}, {Destination: "198.19.0.0/24", Blackhole: true, Metric: 32760}}}),
		resourceSpec(t, Rule, "bypass", RuleSpec{Table: 254, Priority: 20299, BypassService: true}),
		resourceSpec(t, Rule, "policy", RuleSpec{Table: 20300, Priority: 20300, Destination: "198.19.0.0/24"}),
	}}
}
func dualStackRequest(t *testing.T) Request {
	r := linuxRequest(t)
	r.Resources[0] = resourceSpec(t, TUN, "device", InterfaceSpec{Name: "ol-check", MTU: 1280, Addresses: []string{"198.18.99.2/32", "fd42:40::2/128"}})
	routes, _ := spec[RouteSpec](r.Resources[1])
	routes.Routes = append(routes.Routes, RouteEntry{Destination: "fd42:41::/64", Interface: "ol-check", Metric: 10}, RouteEntry{Destination: "fd42:41::/64", Blackhole: true, Metric: 32760})
	r.Resources[1] = resourceSpec(t, Route, "routes", routes)
	r.Resources = append(r.Resources, resourceSpec(t, Rule, "bypass6", RuleSpec{Table: 254, Priority: 20301, BypassService: true, Family: "ipv6"}), resourceSpec(t, Rule, "policy6", RuleSpec{Table: 20300, Priority: 20302, Destination: "fd42:41::/64"}))
	return r
}
func TestDualStackNetworkRequiresFamilyBypassAndMTU(t *testing.T) {
	l := &Linux{}
	if err := l.Validate(dualStackRequest(t)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"missing IPv6 bypass": func(r *Request) { r.Resources = append(r.Resources[:4], r.Resources[5]) },
		"wrong family": func(r *Request) {
			s, _ := spec[RuleSpec](r.Resources[5])
			s.Family = "ipv4"
			r.Resources[5] = resourceSpec(t, Rule, "policy6", s)
		},
		"small MTU": func(r *Request) {
			s, _ := spec[InterfaceSpec](r.Resources[0])
			s.MTU = 1200
			r.Resources[0] = resourceSpec(t, TUN, "device", s)
		},
		"default IPv6": func(r *Request) {
			s, _ := spec[RouteSpec](r.Resources[1])
			s.Routes[2].Destination = "::/0"
			r.Resources[1] = resourceSpec(t, Route, "routes", s)
		},
		"link local": func(r *Request) {
			s, _ := spec[InterfaceSpec](r.Resources[0])
			s.Addresses = []string{"fe80::1/64"}
			r.Resources[0] = resourceSpec(t, TUN, "device", s)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := dualStackRequest(t)
			change(&r)
			if l.Validate(r) == nil {
				t.Fatal("unsafe dual-stack plan")
			}
		})
	}
}
func TestLinuxPlanRejectsUnsafeScope(t *testing.T) {
	l := &Linux{}
	good := linuxRequest(t)
	if e := l.Validate(good); e != nil {
		t.Fatal(e)
	}
	for name, change := range map[string]func(*Request){
		"physical": func(r *Request) {
			r.Resources[0] = resourceSpec(t, TUN, "device", InterfaceSpec{Name: "eth0", MTU: 1200})
		},
		"legacy singleton": func(r *Request) {
			r.Resources[0] = resourceSpec(t, TUN, "device", InterfaceSpec{Name: "ol-exit", MTU: 1200})
		},
		"main table": func(r *Request) {
			s, _ := spec[RouteSpec](r.Resources[1])
			s.Table = 254
			r.Resources[1] = resourceSpec(t, Route, "routes", s)
		},
		"default": func(r *Request) {
			s, _ := spec[RouteSpec](r.Resources[1])
			s.Routes[0].Destination = "0.0.0.0/0"
			r.Resources[1] = resourceSpec(t, Route, "routes", s)
		},
		"foreign device": func(r *Request) {
			s, _ := spec[RouteSpec](r.Resources[1])
			s.Routes[0].Interface = "eth0"
			r.Resources[1] = resourceSpec(t, Route, "routes", s)
		},
		"unguarded": func(r *Request) {
			s, _ := spec[RouteSpec](r.Resources[1])
			s.Routes = s.Routes[:1]
			r.Resources[1] = resourceSpec(t, Route, "routes", s)
		},
		"outside scope": func(r *Request) {
			s, _ := spec[RuleSpec](r.Resources[3])
			s.Destination = "198.18.0.0/24"
			r.Resources[3] = resourceSpec(t, Rule, "policy", s)
		},
		"shell": func(r *Request) {
			r.Resources[0].Spec = json.RawMessage(`{"name":"ol-check","mtu":1200,"command":"touch /tmp/not-allowed"}`)
		},
		"firewall": func(r *Request) {
			r.Resources = append(r.Resources, resourceSpec(t, Firewall, "fw", map[string]string{}))
		},
		"order": func(r *Request) { r.Resources[0], r.Resources[2] = r.Resources[2], r.Resources[0] },
	} {
		t.Run(name, func(t *testing.T) {
			r := linuxRequest(t)
			change(&r)
			if e := l.Validate(r); e == nil {
				t.Fatal("unsafe plan accepted")
			}
		})
	}
	if _, e := NewLinux(0); e == nil {
		t.Fatal("root packet user accepted")
	}
}
func TestLinuxNetworkNamespaceLifecycle(t *testing.T) {
	// This opt-in child exists only inside the Go test binary. The production
	// constructor refuses UID 0; the isolated user namespace maps only UID 0.
	if os.Getenv("OMNILINK_TEST_NETWORK_NAMESPACE") != "1" {
		path, e := exec.LookPath("unshare")
		if e != nil {
			t.Skip("unshare unavailable")
		}
		probe := exec.Command(path, "-Urn", "true")
		if b, e := probe.CombinedOutput(); e != nil {
			t.Skipf("isolated user/network namespaces unavailable: %s", b)
		}
		executable, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "-Urn", executable, "-test.run=^TestLinuxNetworkNamespaceLifecycle$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_NETWORK_NAMESPACE=1")
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("namespace lifecycle: %v\n%s", e, b)
		}
		t.Log(string(b))
		return
	}
	ip, e := exec.LookPath("ip")
	if e != nil {
		t.Fatal(e)
	}
	l := &Linux{ip: ip, uid: 0}
	dir := filepath.Join(t.TempDir(), "journal")
	m, e := Open(dir, l, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	ctx := context.Background()
	r := linuxRequest(t)
	before, e := l.routes(ctx)
	if e != nil {
		t.Fatal(e)
	}
	s := txnApply(t, m, txnPlan(t, m, r))
	if _, e = m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	after, e := l.routes(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if len(after) != len(before) {
		t.Fatalf("routes leaked: %#v", after)
	}
	// Dual-stack tables, family-specific UID bypasses, and /128 kernel output
	// all pass the same journal ownership and rollback path.
	r = dualStackRequest(t)
	s = txnApply(t, m, txnPlan(t, m, r))
	if _, e = m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal("dual-stack confirm", e)
	}
	if _, e = l.run(ctx, "-6", "rule", "add", "priority", "20302", "to", "fd42:42::/64", "table", "20300"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e == nil {
		t.Fatal("foreign IPv6 rule deleted")
	}
	if _, e = l.run(ctx, "-6", "rule", "del", "priority", "20302", "to", "fd42:42::/64", "table", "20300"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal("dual-stack recovery", e)
	}
	after, e = l.routes(ctx)
	if e != nil || len(after) != len(before) {
		t.Fatal("IPv6 routes leaked", after, e)
	}
	// A foreign edit stops cleanup before its dependent interface is removed.
	r = linuxRequest(t)
	s = txnApply(t, m, txnPlan(t, m, r))
	if _, e = l.run(ctx, "-4", "rule", "add", "priority", "20300", "to", "198.18.0.0/24", "table", "20300"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e == nil {
		t.Fatal("foreign PBR change deleted")
	}
	if _, e = l.run(ctx, "-4", "rule", "del", "priority", "20300", "to", "198.18.0.0/24", "table", "20300"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	// A pre-existing device cannot be claimed just because its name is managed.
	if _, e = l.run(ctx, "link", "add", "ol-check", "type", "dummy"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Plan(ctx, r); e == nil {
		t.Fatal("existing interface claimed")
	}
	if _, e = l.run(ctx, "link", "del", "ol-check"); e != nil {
		t.Fatal(e)
	}
	// TAP creation is independent of any Frame protocol support.
	r = linuxRequest(t)
	r.Resources = r.Resources[:1]
	r.Resources[0].Kind = TAP
	s = txnApply(t, m, txnPlan(t, m, r))
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(r.Resources[0].Spec), "eth0") {
		t.Fatal("unexpected physical interface")
	}
}
