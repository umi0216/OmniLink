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

func siteRequest(t *testing.T) Request {
	r := guardedRequest(t)
	r.Mesh = true
	i, _ := spec[InterfaceSpec](r.Resources[0])
	i.Forward = true
	r.Resources[0] = resourceSpec(t, TUN, "interface", i)
	g, _ := DecodeGuard(r.Resources[1])
	g.Sources = append(g.Sources, "198.18.50.0/24", "fd42:50::/64")
	g.Networks = []string{"tcp", "udp", "icmp"}
	consumer := g
	consumer.Interface = ""
	provider := GuardSpec{Direction: "provider", Sources: g.Destinations, Destinations: []string{"198.18.50.0/24", "fd42:50::/64"}, Networks: g.Networks, Ports: g.Ports}
	r.Resources[1] = resourceSpec(t, Firewall, "guard", GuardSpec{Interface: g.Interface, Policies: []GuardSpec{consumer, provider}})
	var resources []Resource
	for _, v := range r.Resources {
		if v.Kind == Rule {
			s, _ := spec[RuleSpec](v)
			if s.BypassService {
				continue
			}
			s.Mesh = true
			v = resourceSpec(t, Rule, v.ID, s)
		}
		resources = append(resources, v)
	}
	for i, f := range []string{"ipv4", "ipv6"} {
		p := "198.18.50.0/24"
		if i == 1 {
			p = "fd42:50::/64"
		}
		resources = append(resources, resourceSpec(t, Forwarding, f, ForwardingSpec{Interface: "lan0", Overlay: "ol-check", Family: f, Prefixes: []string{p}}))
	}
	r.Resources = resources
	return r
}

func TestSiteForwardingNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_SITE_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
			t.Skip("user/network namespaces unavailable")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			t.Skip("nft unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestSiteForwardingNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_SITE_NAMESPACE=1")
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
	if err := l.EnableSiteRouting(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"link", "add", "lan0", "type", "veth", "peer", "name", "host0"},
		{"link", "set", "lan0", "up"}, {"link", "set", "host0", "up"},
		{"address", "add", "198.18.50.1/24", "dev", "lan0"},
		{"-6", "address", "add", "fd42:50::1/64", "dev", "lan0", "nodad"},
	} {
		if _, err := l.run(ctx, args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.nftRun(ctx, []byte("add table inet user_keep\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	m, err := Open(filepath.Join(t.TempDir(), "ledger"), l, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := siteRequest(t)
	for _, f := range []string{"ipv4", "ipv6"} {
		s := ForwardingSpec{Interface: "lan0", Family: f}
		if err := forwardingWrite(s, "forwarding", 0); err != nil {
			t.Fatal(err)
		}
		if f == "ipv6" {
			if err := forwardingWrite(s, "accept_ra", 1); err != nil {
				t.Fatal(err)
			}
		}
	}
	p := txnPlan(t, m, r)
	for _, res := range p.Request.Resources {
		if res.Kind != Forwarding {
			continue
		}
		s, _ := spec[ForwardingSpec](res)
		if s.Before == nil || s.Before.Forward != 0 {
			t.Fatal("missing captured settings")
		}
		b, _ := forwardingImage(s)
		if *b != *s.Before {
			t.Fatal("preview changed physical settings")
		}
	}
	// Browser-supplied saved values are not trusted, even if numerically valid.
	if _, err := m.Plan(ctx, p.Request); err == nil {
		t.Fatal("caller restoration values accepted")
	}
	s := txnApply(t, m, p)
	if _, err := m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	for _, res := range p.Request.Resources {
		if res.Kind != Forwarding {
			continue
		}
		f, _ := spec[ForwardingSpec](res)
		b, _ := forwardingImage(f)
		if *b != desiredForwarding(f) {
			t.Fatal("wrong effective forwarding/RA")
		}
	}
	if err := m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err != nil {
		t.Fatal(err)
	}
	siteForwardingTraffic(t, l, m, r, s)
	if _, err := m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	for _, res := range p.Request.Resources {
		if res.Kind != Forwarding {
			continue
		}
		f, _ := spec[ForwardingSpec](res)
		b, _ := forwardingImage(f)
		if *b != *f.Before {
			t.Fatal("saved forwarding/RA not restored")
		}
	}
	b, err := l.nftRun(ctx, nil, "-j", "list", "tables")
	if err != nil || strings.Contains(string(b), "omnilink_") || !strings.Contains(string(b), "user_keep") {
		t.Fatal("cleanup affected foreign tables or leaked owned table", string(b), err)
	}
	// Changes between preview/apply are rejected before acquiring any resources.
	p = txnPlan(t, m, r)
	f := ForwardingSpec{Interface: "lan0", Family: "ipv6"}
	if err = forwardingWrite(f, "accept_ra", 0); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Apply(ctx, p); err == nil {
		t.Fatal("stale physical settings applied")
	}
	if err = forwardingWrite(f, "accept_ra", 1); err != nil {
		t.Fatal(err)
	}
	// IPv6 force_forwarding leaves Router Advertisement behavior untouched;
	// subsequent operator RA changes must survive cleanup.
	p = txnPlan(t, m, r)
	s = txnApply(t, m, p)
	if err = forwardingWrite(f, "accept_ra", 0); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	if value, _ := forwardingRead(f, "accept_ra"); value != 0 {
		t.Fatal("foreign RA lost")
	}
	if err = forwardingWrite(f, "accept_ra", 1); err != nil {
		t.Fatal(err)
	}
	siteLocalOnlyTraffic(t, l, m)
	// A replaced physical interface must not inherit restoration writes.
	p = txnPlan(t, m, r)
	s = txnApply(t, m, p)
	if _, err = l.run(ctx, "link", "del", "lan0"); err != nil {
		t.Fatal(err)
	}
	if _, err = l.run(ctx, "link", "add", "lan0", "type", "dummy"); err != nil {
		t.Fatal(err)
	}
	if err = forwardingWrite(f, "accept_ra", 0); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	if value, _ := forwardingRead(f, "accept_ra"); value != 0 {
		t.Fatal("replacement interface modified")
	}
}

func TestSiteForwardingRejectsUnownedScope(t *testing.T) {
	l := &Linux{nft: "nft", siteRouting: true}
	r := siteRequest(t)
	if err := l.Validate(r); err != nil {
		t.Fatal(err)
	}
	last := len(r.Resources) - 1
	f, _ := spec[ForwardingSpec](r.Resources[last])
	f.Prefixes = []string{"fd42:untrusted::/64"}
	r.Resources[last].Spec, _ = json.Marshal(f)
	if l.Validate(r) == nil {
		t.Fatal("malformed LAN accepted")
	}
	f.Prefixes = []string{"fd43:50::/64"}
	r.Resources[last].Spec, _ = json.Marshal(f)
	if l.Validate(r) == nil {
		t.Fatal("unowned LAN accepted")
	}
	f.Interface = "../../all"
	r.Resources[last].Spec, _ = json.Marshal(f)
	if l.Validate(r) == nil {
		t.Fatal("unsafe sysctl target accepted")
	}
}
