package model

import (
	"errors"
	"net/netip"
	"slices"
	"time"
)

// AddressAllocation is authoritative ownership, not host interface configuration.
// Ownership is immutable; authority may renew its lease or revoke it. Tombstones retain ownership until
// an explicitly implemented fenced-reuse protocol can safely release a prefix.
type AddressAllocation struct {
	Pool          *ResourceRef `json:"pool,omitempty"`
	Schema        int          `json:"schema"`
	Ref           ResourceRef  `json:"ref"`
	RoutingDomain string       `json:"routing_domain"`
	Owner         string       `json:"owner"`
	Generation    uint64       `json:"generation"`
	Renewals      uint64       `json:"renewals,omitempty"`
	Prefixes      []string     `json:"prefixes"`
	ExpiresAt     time.Time    `json:"expires_at"`
	Enabled       bool         `json:"enabled"`
}

// SourceAuthorization is issued with a Grant; a consumer cannot enlarge it by
// editing a Binding, configuring a NIC or advertising physical endpoints.
type SourceAuthorization struct {
	RoutingDomain string        `json:"routing_domain"`
	Allocations   []ResourceRef `json:"allocations"`
	Prefixes      []string      `json:"prefixes"`
}

// SourcePolicy is compiled from a trusted resource view, never accepted as a
// caller's declaration of ownership. Its digest participates in the session plan.
type SourcePolicy struct {
	Network       string              `json:"network"`
	RoutingDomain string              `json:"routing_domain"`
	Owner         string              `json:"owner"`
	Allocations   []AddressAllocation `json:"allocations"`
	Prefixes      []string            `json:"prefixes"`
	ExpiresAt     time.Time           `json:"expires_at"`
}

type SourceSet struct{ prefixes []netip.Prefix }

func ParseSourceSet(values []string) (SourceSet, error) {
	var out SourceSet
	if len(values) == 0 || len(values) > 256 {
		return out, errors.New("source prefixes required (maximum 256)")
	}
	reserved := []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96", "fe80::/10", "ff00::/8"}
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.String() != value {
			return SourceSet{}, errors.New("source prefix must be canonical unicast CIDR")
		}
		for _, bad := range reserved {
			if p.Overlaps(netip.MustParsePrefix(bad)) {
				return SourceSet{}, errors.New("source prefix overlaps reserved addressing")
			}
		}
		for _, prior := range out.prefixes {
			if prior.Overlaps(p) {
				return SourceSet{}, errors.New("overlapping source prefixes")
			}
		}
		out.prefixes = append(out.prefixes, p)
	}
	slices.SortFunc(out.prefixes, func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}
		return a.Bits() - b.Bits()
	})
	return out, nil
}
func (s SourceSet) Allows(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
		return false
	}
	for _, p := range s.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
func (s SourceSet) Contains(other SourceSet) bool {
	if len(other.prefixes) == 0 {
		return false
	}
	for _, p := range other.prefixes {
		found := false
		for _, parent := range s.prefixes {
			if parent.Addr().BitLen() == p.Addr().BitLen() && parent.Bits() <= p.Bits() && parent.Contains(p.Addr()) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func (s SourceSet) Overlaps(other SourceSet) bool {
	for _, a := range s.prefixes {
		for _, b := range other.prefixes {
			if a.Overlaps(b) {
				return true
			}
		}
	}
	return false
}
func (s SourceSet) Prefixes() []string {
	out := make([]string, 0, len(s.prefixes))
	for _, p := range s.prefixes {
		out = append(out, p.String())
	}
	return out
}
func (s SourceSet) Families() []string {
	var out []string
	for _, p := range s.prefixes {
		f := "ipv6"
		if p.Addr().Is4() {
			f = "ipv4"
		}
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

func (a AddressAllocation) Validate() error {
	if a.Schema != 1 || a.Ref.Network == "" || a.Ref.ID == "" || a.Ref.Revision == "" || a.Owner == "" || a.RoutingDomain == "" || len(a.RoutingDomain) > 64 || a.Generation == 0 || a.ExpiresAt.IsZero() {
		return errors.New("invalid address allocation")
	}
	_, err := ParseSourceSet(a.Prefixes)
	return err
}
func ResolveSources(network, owner string, request *SourceAuthorization, allocations []AddressAllocation) (SourcePolicy, error) {
	fail := func() (SourcePolicy, error) {
		return SourcePolicy{}, errors.New("source authorization missing, revoked or exceeds owned prefixes")
	}
	if request == nil || request.RoutingDomain == "" || len(request.Allocations) == 0 || len(request.Allocations) > 32 {
		return fail()
	}
	wanted, err := ParseSourceSet(request.Prefixes)
	if err != nil {
		return fail()
	}
	policy := SourcePolicy{Network: network, Owner: owner, RoutingDomain: request.RoutingDomain, Prefixes: wanted.Prefixes()}
	owned := []string{}
	seen := map[ResourceRef]bool{}
	for _, ref := range request.Allocations {
		if seen[ref] || ref.Network != network {
			return fail()
		}
		seen[ref] = true
		found := false
		for _, a := range allocations {
			if a.Ref != ref {
				continue
			}
			if a.Validate() != nil || !a.Enabled || a.Owner != owner || a.RoutingDomain != request.RoutingDomain {
				return fail()
			}
			owned = append(owned, a.Prefixes...)
			a.Prefixes = append([]string(nil), a.Prefixes...)
			policy.Allocations = append(policy.Allocations, a)
			if policy.ExpiresAt.IsZero() || a.ExpiresAt.Before(policy.ExpiresAt) {
				policy.ExpiresAt = a.ExpiresAt
			}
			found = true
			break
		}
		if !found {
			return fail()
		}
	}
	set, err := ParseSourceSet(owned)
	if err != nil || !set.Contains(wanted) {
		return fail()
	}
	slices.SortFunc(policy.Allocations, func(a, b AddressAllocation) int {
		if a.Ref.ID < b.Ref.ID {
			return -1
		}
		if a.Ref.ID > b.Ref.ID {
			return 1
		}
		return 0
	})
	return policy, nil
}
