package model

import (
	"net/netip"
	"testing"
	"time"
)

func TestSourceSetRejectsSpoofingAndAmbiguousRanges(t *testing.T) {
	s, err := ParseSourceSet([]string{"10.40.0.0/24", "10.42.0.7/32", "fd00:40::/64"})
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"10.40.0.9": true, "10.42.0.7": true, "fd00:40::9": true, "10.41.0.1": false, "10.42.0.8": false, "::ffff:10.40.0.9": false, "fe80::1%eth0": false} {
		if s.Allows(netip.MustParseAddr(ip)) != want {
			t.Fatal(ip)
		}
	}
	for _, bad := range [][]string{nil, {}, {"0.0.0.0/0"}, {"10.40.0.1/24"}, {"10.40.0.0/24", "10.40.0.9/32"}, {"127.0.0.1/32"}, {"::ffff:10.40.0.9/128"}, {"fe80::/64"}, {"ff00::/8"}} {
		if _, err := ParseSourceSet(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	narrow, _ := ParseSourceSet([]string{"10.40.0.128/25"})
	wide, _ := ParseSourceSet([]string{"10.40.0.0/23"})
	if !s.Contains(narrow) || s.Contains(wide) {
		t.Fatal("CIDR subset check")
	}
	returned := s.Prefixes()
	returned[0] = "0.0.0.0/0"
	if s.Allows(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("mutable set escaped")
	}
}
func TestResolveSourceAuthorizationFromOwnership(t *testing.T) {
	a := AddressAllocation{Schema: 1, Ref: ResourceRef{"network-a", "a", "revision-a"}, Owner: "node-b", RoutingDomain: "mesh", Generation: 1, Enabled: true, Prefixes: []string{"10.40.0.0/24"}, ExpiresAt: time.Now().Add(time.Hour)}
	b := a
	b.Ref.ID = "b"
	b.Ref.Revision = "revision-b"
	b.Prefixes = []string{"10.42.0.0/24"}
	b.ExpiresAt = a.ExpiresAt.Add(-time.Minute)
	request := SourceAuthorization{RoutingDomain: "mesh", Allocations: []ResourceRef{b.Ref, a.Ref}, Prefixes: []string{"10.40.0.2/32", "10.42.0.0/25"}}
	p, err := ResolveSources("network-a", "node-b", &request, []AddressAllocation{a, b})
	if err != nil || !p.ExpiresAt.Equal(b.ExpiresAt) || len(p.Prefixes) != 2 {
		t.Fatal(p, err)
	}
	a.Prefixes[0] = "10.43.0.0/24"
	if p.Allocations[0].Prefixes[0] != "10.40.0.0/24" {
		t.Fatal("mutable authority escaped")
	}
	a.Prefixes[0] = "10.40.0.0/24"
	for _, mutate := range []func(*SourceAuthorization, *AddressAllocation){
		func(r *SourceAuthorization, a *AddressAllocation) { r.Prefixes = []string{"10.40.0.0/23"} },
		func(r *SourceAuthorization, a *AddressAllocation) { r.RoutingDomain = "foreign" },
		func(r *SourceAuthorization, a *AddressAllocation) { a.Owner = "other-node" },
		func(r *SourceAuthorization, a *AddressAllocation) { a.Enabled = false },
		func(r *SourceAuthorization, a *AddressAllocation) { a.Ref.Revision = "reassigned" },
		func(r *SourceAuthorization, a *AddressAllocation) { a.Generation = 0 },
		func(r *SourceAuthorization, a *AddressAllocation) { r.Allocations = []ResourceRef{a.Ref, a.Ref} },
	} {
		r := request
		owned := a
		mutate(&r, &owned)
		if _, err := ResolveSources("network-a", "node-b", &r, []AddressAllocation{owned, b}); err == nil {
			t.Fatal("source escalation accepted")
		}
	}
	if _, err := ResolveSources("other-network", "node-b", &request, []AddressAllocation{a, b}); err == nil {
		t.Fatal("cross-network authorization")
	}
}
