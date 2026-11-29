package model

import "testing"

func TestLegacyResourcesPreservePolicies(t *testing.T) {
	app := Service{ID: "service", Name: "exit", Kind: "exit", Enabled: true, Hosts: []string{"*.example.com"}, Ports: []uint16{443}}
	a, err := NormalizeLegacyService("network", "A", app)
	if err != nil {
		t.Fatal(err)
	}
	packet := app
	packet.Kind = "network-exit"
	packet.Hosts = []string{"*"}
	packet.Ports = nil
	b, err := NormalizeLegacyService("network", "A", packet)
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != "egress" || b.Kind != "egress" || a.Exit.Ports.All || !b.Exit.Ports.All || len(a.Exit.Networks) != 1 || len(b.Exit.Networks) != 2 || len(b.Exit.Families) != 1 {
		t.Fatal("migration widened or lost legacy policy")
	}
	app.Ports = nil
	if _, err := NormalizeLegacyService("network", "A", app); err == nil {
		t.Fatal("empty TCP ports became all")
	}
	if (PortSet{All: true, Values: []uint16{443}}).Allows(80) {
		t.Fatal("ambiguous port policy accepted")
	}
	port, err := NormalizeLegacyService("network", "A", Service{ID: "port", Target: "127.0.0.1:8080"})
	if err != nil || port.Kind != "port" || port.Exit != nil {
		t.Fatal("generic model forced port into exit")
	}
	access, err := LegacyAccess("ip", "127.0.0.1:18090")
	if err != nil || access.Mode != "packet-listener" {
		t.Fatal("legacy listener claimed an installed TUN")
	}
}
func TestResourceIdentityAndRevisionIsolation(t *testing.T) {
	s, _ := NormalizeLegacyService("n", "A", Service{ID: "s", Kind: "exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443}})
	g := AccessGrant{Schema: 1, Ref: ResourceRef{"n", "g", "v1"}, Service: s.Ref, Provider: "A", Consumer: "B", Enabled: true}
	b := AccessBinding{Schema: 1, Ref: ResourceRef{"n", "b", "v1"}, Grant: g.Ref, Consumer: "B", Enabled: true}
	if err := ValidateResourceLinks(s, g, b); err != nil {
		t.Fatal(err)
	}
	localGrant, localBinding := g, b
	localGrant.Consumer = "A"
	localBinding.Consumer = "A"
	if err := ValidateResourceLinks(s, localGrant, localBinding); err != nil {
		t.Fatal("generic resource cannot serve a local ingress", err)
	}
	for _, mutate := range []func(*AccessBinding){func(b *AccessBinding) { b.Ref.Network = "other" }, func(b *AccessBinding) { b.Consumer = "C" }, func(b *AccessBinding) { b.Grant.Revision = "old" }, func(b *AccessBinding) { b.Enabled = false }} {
		copy := b
		mutate(&copy)
		if ValidateResourceLinks(s, g, copy) == nil {
			t.Fatal("cross scope or revoked binding accepted")
		}
	}
}
