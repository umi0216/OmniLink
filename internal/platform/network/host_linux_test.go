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

func TestHostNamespaceOwnershipAndRollback(t *testing.T) {
	if os.Getenv("OMNILINK_HOST_NAMESPACE") != "1" {
		if exec.Command("unshare", "-Urn", "true").Run() != nil {
			t.Skip("user namespaces unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestHostNamespaceOwnershipAndRollback$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_HOST_NAMESPACE=1")
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("%v\n%s", e, b)
		}
		t.Log(string(b))
		return
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if self == host {
		t.Fatal("private namespace required")
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 1000, ip: ip}
	if e := l.EnableKernelGuard(); e != nil {
		t.Fatal(e)
	}
	if e := l.enableHostNetworks(t.TempDir()); e != nil {
		t.Fatal(e)
	}
	if _, e := l.run(ctx, "link", "add", "eth0", "type", "dummy"); e != nil {
		t.Fatal(e)
	}
	if _, e := l.nftRun(ctx, []byte("add table inet unrelated\n"), "-f", "-"); e != nil {
		t.Fatal(e)
	}
	if _, e := l.run(ctx, "link", "set", "dev", "eth0", "up"); e != nil {
		t.Fatal(e)
	}
	original, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", "unrelated")
	manager, e := Open(filepath.Join(t.TempDir(), "ledger"), l, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer manager.Close()
	s := testHost()
	s.Zone.Rules = []HostRule{{Direction: "input", Family: "ipv4", Protocol: "tcp", Action: "accept", Ports: []uint16{80, 443}}, {Direction: "input", Family: "ipv6", Protocol: "icmp", Action: "reject"}}
	data, _ := json.Marshal(s)
	r := Request{Owner: Owner{Network: "local-system", Node: "local", Binding: "lan"}, Revision: "v1", Resources: []Resource{{Kind: HostNetwork, ID: "lan", Spec: data}}}
	p, e := manager.Plan(ctx, r)
	if e != nil {
		t.Fatal(e)
	}
	// Reusing the parent name for a different device invalidates the preview.
	if _, e = l.run(ctx, "link", "set", "eth0", "name", "old0"); e != nil {
		t.Fatal(e)
	}
	if _, e = l.run(ctx, "link", "add", "eth0", "type", "dummy"); e != nil {
		t.Fatal(e)
	}
	if _, e = l.run(ctx, "link", "set", "eth0", "up"); e != nil {
		t.Fatal(e)
	}
	if _, e = manager.Apply(ctx, p); e == nil {
		t.Fatal("replaced VLAN parent accepted")
	}
	l.run(ctx, "link", "delete", "eth0")
	l.run(ctx, "link", "set", "old0", "name", "eth0")
	state, e := manager.Apply(ctx, p)
	if e != nil {
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", hostTable(s))
		expected, _ := json.Marshal(hostNFT(s, state.Transaction))
		links, _ := l.run(ctx, "-d", "-j", "link", "show")
		t.Fatalf("apply %v\nlinks %s\nactual %s\nexpected %s", e, links, dump, expected)
	}
	if _, e = manager.Confirm(ctx, r.Owner, state.Transaction); e != nil {
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", hostTable(s))
		t.Fatalf("confirm: %v\n%s", e, dump)
	}
	if _, e = manager.Plan(ctx, r); e == nil {
		t.Fatal("duplicate ownership accepted")
	}
	if _, e = l.run(ctx, "address", "add", "198.51.100.1/24", "dev", s.Name); e != nil {
		t.Fatal(e)
	}
	if _, e = manager.Recover(ctx, r.Owner, state.Transaction); e == nil || !strings.Contains(e.Error(), "external") {
		t.Fatalf("external mutation not retained: %v", e)
	}
	if _, e = l.run(ctx, "address", "delete", "198.51.100.1/24", "dev", s.Name); e != nil {
		t.Fatal(e)
	}
	if _, e = manager.Recover(ctx, r.Owner, state.Transaction); e != nil {
		t.Fatal(e)
	}
	// An unconfirmed change is automatically removed after its deadline.
	p, e = manager.Plan(ctx, r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = manager.Apply(ctx, p); e != nil {
		t.Fatal(e)
	}
	time.Sleep(1100 * time.Millisecond)
	if e = manager.Reconcile(ctx, false); e != nil {
		t.Fatal(e)
	}
	rows, e := l.links(ctx)
	if e != nil {
		t.Fatal(e)
	}
	for _, link := range rows {
		if link.Name == s.Name {
			t.Fatal("timeout did not remove interface")
		}
	}
	// Recover creation interrupted before the alias/address commands.
	partial, _ := spec[HostSpec](p.Request.Resources[0])
	token := strings.Repeat("a", 64)
	if e = createHostLink(ctx, partial, token); e != nil {
		t.Fatal(e)
	}
	if e = l.removeHost(ctx, token, p.Request.Resources[0]); e != nil {
		t.Fatal("partial link recovery", e)
	}
	after, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", "unrelated")
	if string(original) != string(after) {
		t.Fatal("unrelated firewall changed")
	}
}
func TestHostDHCPConfigBounded(t *testing.T) {
	s := testHost()
	s.DHCP = &HostDHCP{Start: "192.0.2.10", End: "192.0.2.20", LeaseSeconds: 3600}
	text := hostDHCPConfig(s, "/tmp/owned.leases")
	for _, expected := range []string{"port=0", "interface=ol-lan", "dhcp-range=192.0.2.10,192.0.2.20,255.255.255.0,3600s", "dhcp-option=option:dns-server\n", "dhcp-option=option:router\n"} {
		if !strings.Contains(text, expected) {
			t.Fatal(text)
		}
	}
}
