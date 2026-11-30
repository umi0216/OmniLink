package app

import (
	"encoding/json"
	"reflect"
	"testing"

	"stunturn/internal/platform/network"
)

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
