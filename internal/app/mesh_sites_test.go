package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"stunturn/internal/platform/network"
)

func TestMeshSiteCapabilityCheckDoesNotWithdrawLiveResources(t *testing.T) {
	m := managerFixture(t)
	dir, err := os.MkdirTemp("", "ol-site-caps-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	m.config.NetworkSocket = filepath.Join(dir, "helper.sock")
	l, err := net.Listen("unix", m.config.NetworkSocket)
	if err != nil {
		t.Fatal(err)
	}
	var nat atomic.Bool
	var mutations atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/status" {
			mutations.Add(1)
			http.Error(w, "mutation", 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"capabilities": []network.Capability{{Kind: network.Forwarding, Available: true}, {Kind: network.NAT, Available: nat.Load()}}, "transactions": []any{map[string]any{"phase": "confirmed"}}})
	})}
	go server.Serve(l)
	defer server.Close()
	c := meshConfig{Attachments: []meshAttachment{{Interface: "lan0", AddressMode: "preserve"}}}
	if err = m.checkMeshSiteCapabilities(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	c.Attachments[0].AddressMode = "masquerade"
	if m.checkMeshSiteCapabilities(context.Background(), c) == nil {
		t.Fatal("unsupported NAT preview accepted")
	}
	nat.Store(true)
	if err = m.checkMeshSiteCapabilities(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if mutations.Load() != 0 {
		t.Fatal("capability preview changed live resources")
	}
}

func TestMeshSiteScopeUsesOwnershipAndCurrentGrants(t *testing.T) {
	c := meshConfig{Forward: true, Interface: "ol-mesh", Addresses: []string{"198.18.1.1/32"}, Attachments: []meshAttachment{{Interface: "lan0", Prefixes: []string{"192.0.2.0/24", "2001:db8:42::/64"}}}}
	owned := []string{"198.18.1.1/32", "192.0.2.0/24", "2001:db8:42::/64"}
	if err := validateMeshAttachments(c, owned); err != nil {
		t.Fatal(err)
	}
	g := network.GuardSpec{Interface: c.Interface, Policies: []network.GuardSpec{
		{Direction: "provider", Sources: []string{"198.18.2.1/32"}, Destinations: []string{"192.0.2.4/32"}},
		{Direction: "consumer", Sources: []string{"2001:db8:42::10/128"}, Destinations: []string{"2001:db8:43::/64"}},
	}}
	resources := meshForwardingResources(c, g)
	if len(resources) != 2 {
		t.Fatal("wrong authorized attachments", resources)
	}
	var prefixes []string
	for _, r := range resources {
		var f network.ForwardingSpec
		if json.Unmarshal(r.Spec, &f) != nil || f.Before != nil || f.Interface != "lan0" {
			t.Fatal("invalid manager request")
		}
		prefixes = append(prefixes, f.Prefixes...)
	}
	if !reflect.DeepEqual(prefixes, []string{"192.0.2.4/32", "2001:db8:42::10/128"}) {
		t.Fatal("declaration broadened grant", prefixes)
	}
	if len(meshForwardingResources(c, network.GuardSpec{})) != 0 {
		t.Fatal("ungranted attachment activated")
	}
	c.Attachments[0].Prefixes = []string{"192.0.2.0/23"}
	if validateMeshAttachments(c, owned) == nil {
		t.Fatal("claimed larger source scope accepted")
	}
	c.Attachments[0].Prefixes = []string{"198.18.1.1/32"}
	if validateMeshAttachments(c, owned) == nil {
		t.Fatal("virtual address confused with LAN attachment")
	}
	c.Attachments[0].Prefixes = []string{"192.0.2.0/24"}
	c.Forward = false
	if validateMeshAttachments(c, owned) == nil {
		t.Fatal("attachment bypassed forwarding switch")
	}
}

func TestMeshSiteNATIsExplicitAndGrantScoped(t *testing.T) {
	c := meshConfig{Forward: true, Interface: "ol-mesh", Attachments: []meshAttachment{{Interface: "lan0", Prefixes: []string{"192.0.2.0/24", "2001:db8:42::/64"}}}}
	g := network.GuardSpec{Policies: []network.GuardSpec{
		{Direction: "provider", Sources: []string{"198.18.2.1/32", "2001:db8:43::1/128"}, Destinations: []string{"192.0.2.4/32", "2001:db8:42::4/128", "198.19.0.0/24"}, Networks: []string{"tcp"}, Ports: []uint16{443}},
		{Direction: "consumer", Sources: []string{"192.0.2.0/24"}, Destinations: []string{"198.18.2.0/24"}, Networks: []string{"udp"}},
	}}
	if len(meshNATResources(c, g)) != 0 {
		t.Fatal("implicit NAT")
	}
	c.Attachments[0].AddressMode = "masquerade"
	resources := meshNATResources(c, g)
	if len(resources) != 2 {
		t.Fatal("dual-stack NAT missing", resources)
	}
	for i, r := range resources {
		var n network.NATSpec
		if err := json.Unmarshal(r.Spec, &n); err != nil {
			t.Fatal(err)
		}
		if n.Interface != "lan0" || len(n.Policies) != 1 {
			t.Fatal("wrong NAT scope", n)
		}
		p := n.Policies[0]
		if !reflect.DeepEqual(p.Sources, []string{g.Policies[0].Sources[i]}) || !reflect.DeepEqual(p.Destinations, []string{g.Policies[0].Destinations[i]}) || !reflect.DeepEqual(p.Ports, []uint16{443}) || !reflect.DeepEqual(p.Networks, []string{"tcp"}) {
			t.Fatal("NAT widened grant or translated consumer traffic", p)
		}
	}
	if len(meshNATResources(c, network.GuardSpec{})) != 0 {
		t.Fatal("NAT survived revocation")
	}
	c.Attachments[0].AddressMode = "unknown"
	if validateMeshAttachments(c, c.Attachments[0].Prefixes) == nil {
		t.Fatal("silently accepted unknown address treatment")
	}
}
