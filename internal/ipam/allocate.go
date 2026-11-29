// Package ipam selects addresses from trusted pools. It has no side effects;
// callers must select and persist within the same authoritative transaction.
package ipam

import (
	"errors"
	"net/netip"
	"slices"
	"stunturn/internal/model"
)

// Hosts allocates count host addresses in each configured family, or nothing.
// All ownership records (including revoked/expired ones) remain reservations.
// Allocation skips entire occupied CIDRs, never enumerating an IPv6 subnet.
func Hosts(pool model.AddressPool, records []model.AddressAllocation, count int) ([]string, error) {
	if err := pool.Validate(); err != nil {
		return nil, err
	}
	if !pool.Enabled || count < 1 || count > 16 {
		return nil, errors.New("enabled pool and count 1–16 required")
	}
	ranges, _ := model.ParseSourceSet(pool.Prefixes)
	var used []netip.Prefix
	for _, a := range records {
		if a.RoutingDomain != pool.RoutingDomain {
			continue
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		for _, v := range a.Prefixes {
			used = append(used, netip.MustParsePrefix(v))
		}
	}
	slices.SortFunc(used, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	var out []string
	for _, text := range ranges.Prefixes() {
		block := netip.MustParsePrefix(text)
		candidate := block.Addr()
		last := lastAddress(block)
		// Reserve IPv4 network/broadcast for subnets, and IPv6 subnet-router anycast.
		reserveBase := block.Bits() < block.Addr().BitLen() && (!block.Addr().Is4() || block.Bits() < 31)
		if reserveBase {
			candidate = candidate.Next()
		}
		for n := 0; n < count; n++ {
			for _, occupied := range used {
				if occupied.Contains(candidate) {
					candidate = lastAddress(occupied).Next()
				}
			}
			if !candidate.IsValid() || !block.Contains(candidate) || reserveBase && block.Addr().Is4() && candidate == last {
				return nil, errors.New("address pool exhausted; reserved addresses are not reused")
			}
			out = append(out, netip.PrefixFrom(candidate, candidate.BitLen()).String())
			candidate = candidate.Next()
		}
	}
	return out, nil
}
func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Addr().As16()
	offset := 0
	if p.Addr().Is4() {
		offset = 96
	}
	for bit := p.Bits() + offset; bit < 128; bit++ {
		b[bit/8] |= 1 << uint(7-bit%8)
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		a = a.Unmap()
	}
	return a
}
