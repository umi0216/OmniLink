package network

import (
	"encoding/json"
	"testing"
)

func TestNATRequiresCurrentProviderScope(t *testing.T) {
	forward := true
	g := GuardSpec{Interface: "ol-sites", Forwarding: &forward, PostDNAT: true, Direction: "provider", Sources: []string{"198.19.0.0/24"}, Destinations: []string{"198.18.0.0/24"}, Networks: []string{"tcp", "udp"}, Ports: []uint16{8080}}
	f := ForwardingSpec{Interface: "eth0", Overlay: g.Interface, Family: "ipv4", Prefixes: g.Destinations}
	policy := g
	policy.Interface = ""
	policy.Forwarding = nil
	policy.PostDNAT = false
	s := NATSpec{Mode: "masquerade", Interface: f.Interface, Overlay: g.Interface, Family: "ipv4", Policies: []GuardSpec{policy}}
	makeResource := func(k Kind, x any) Resource { b, _ := json.Marshal(x); return Resource{Kind: k, Spec: b} }
	r := Request{Resources: []Resource{makeResource(Firewall, g), makeResource(Forwarding, f)}}
	if err := validateNAT(r, s); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*NATSpec){
		func(s *NATSpec) { s.Policies[0].Sources = []string{"198.19.0.0/16"} },
		func(s *NATSpec) { s.Policies[0].Destinations = []string{"198.20.0.0/24"} },
		func(s *NATSpec) { s.Policies[0].Ports = nil },
		func(s *NATSpec) { s.Policies[0].Networks = []string{"icmp"} },
		func(s *NATSpec) { s.Policies[0].Direction = "consumer" },
		func(s *NATSpec) { s.Interface = "other" },
		func(s *NATSpec) { s.Family = "ipv6" },
		func(s *NATSpec) { s.Mode = "implicit" },
	} {
		copy := s
		copy.Policies = append([]GuardSpec(nil), s.Policies...)
		change(&copy)
		if validateNAT(r, copy) == nil {
			t.Fatal("NAT expanded policy", copy)
		}
	}
	g.PostDNAT = false
	r.Resources[0] = makeResource(Firewall, g)
	if validateNAT(r, s) == nil {
		t.Fatal("NAT admitted without actual target enforcement")
	}
}
