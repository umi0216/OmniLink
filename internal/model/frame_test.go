package model

import (
	"testing"
	"time"
)

func TestFrameOwnershipRequiresDomainMACAndIPAuthority(t *testing.T) {
	d := BridgeDomain{Schema: 1, Ref: ResourceRef{"network", "domain", "v1"}, Name: "private", RoutingDomain: "l2", VNI: 42, MTU: 1280, Enabled: true}
	a := AddressAllocation{Schema: 1, Ref: ResourceRef{"network", "address", "v1"}, RoutingDomain: "l2", Owner: "a", Generation: 1, Prefixes: []string{"10.42.1.1/32", "fd42:1::1/128"}, ExpiresAt: time.Now().Add(time.Hour), Enabled: true}
	m := MACAllocation{Schema: 1, Ref: ResourceRef{"network", "mac", "v1"}, Domain: d.Ref, Owner: "a", MAC: "02:00:00:00:00:01", IPs: SourceAuthorization{RoutingDomain: "l2", Allocations: []ResourceRef{a.Ref}, Prefixes: []string{"10.42.1.1/32", "fd42:1::1/128"}}, ExpiresAt: a.ExpiresAt.Add(-time.Minute), Enabled: true}
	auth := FrameAuthorization{Domain: d.Ref, Allocations: []ResourceRef{m.Ref}}
	p, e := ResolveFrameSources("network", "a", &auth, []BridgeDomain{d}, []MACAllocation{m}, []AddressAllocation{a})
	if e != nil || !p.ExpiresAt.Equal(m.ExpiresAt) || p.Sources[0].LinkLocal != "fe80::ff:fe00:1" {
		t.Fatal(p, e)
	}
	m.IPs.Prefixes[0] = "10.42.2.1/32"
	if p.Sources[0].Allocation.IPs.Prefixes[0] != "10.42.1.1/32" {
		t.Fatal("mutable ownership escaped")
	}
	m.IPs.Prefixes[0] = "10.42.1.1/32"
	for _, mutate := range []func(*FrameAuthorization, *BridgeDomain, *MACAllocation, *AddressAllocation){
		func(_ *FrameAuthorization, _ *BridgeDomain, m *MACAllocation, _ *AddressAllocation) {
			m.Owner = "foreign"
		},
		func(_ *FrameAuthorization, _ *BridgeDomain, m *MACAllocation, _ *AddressAllocation) {
			m.Enabled = false
		},
		func(_ *FrameAuthorization, d *BridgeDomain, _ *MACAllocation, _ *AddressAllocation) {
			d.Enabled = false
		},
		func(_ *FrameAuthorization, _ *BridgeDomain, _ *MACAllocation, a *AddressAllocation) {
			a.Enabled = false
		},
		func(_ *FrameAuthorization, _ *BridgeDomain, m *MACAllocation, _ *AddressAllocation) {
			m.Domain.Revision = "stale"
		},
		func(_ *FrameAuthorization, _ *BridgeDomain, m *MACAllocation, _ *AddressAllocation) {
			m.IPs.Prefixes = []string{"10.42.1.0/24"}
		},
		func(auth *FrameAuthorization, _ *BridgeDomain, _ *MACAllocation, _ *AddressAllocation) {
			auth.Allocations = append(auth.Allocations, auth.Allocations[0])
		},
	} {
		r, x, y, z := auth, d, m, a
		mutate(&r, &x, &y, &z)
		if _, e := ResolveFrameSources("network", "a", &r, []BridgeDomain{x}, []MACAllocation{y}, []AddressAllocation{z}); e == nil {
			t.Fatal("frame authority escalation accepted")
		}
	}
	if _, e := ResolveFrameSources("other", "a", &auth, []BridgeDomain{d}, []MACAllocation{m}, []AddressAllocation{a}); e == nil {
		t.Fatal("cross-network frame authority accepted")
	}
}
func TestMACCanonicalAndUnicast(t *testing.T) {
	for _, v := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "02-00-00-00-00-01", "02:00:00:00:00:AA", "02:00:00:00:00:01:00:00"} {
		if _, e := CanonicalMAC(v); e == nil {
			t.Fatal(v)
		}
	}
	if _, e := CanonicalMAC("a0:00:00:00:00:01"); e != nil {
		t.Fatal(e)
	}
}
