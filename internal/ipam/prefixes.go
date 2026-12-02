package ipam

import (
	"errors"
	"net/netip"
	"slices"

	"stunturn/internal/model"
)

// Prefixes delegates count aligned CIDRs per configured family atomically.
// lengths must explicitly name every pool family. Host selection and subnet
// delegation differ deliberately: a delegated block includes its base address;
// it does not imply assigning that address to a NIC or enabling forwarding.
// Tombstones remain occupied. Work is bounded by records and requested blocks,
// not the number of individual addresses in the pool.
func Prefixes(pool model.AddressPool, records []model.AddressAllocation, count int, lengths map[string]int) ([]string, error) {
	if err := pool.Validate(); err != nil {
		return nil, err
	}
	if !pool.Enabled || count < 1 || count > 16 || len(lengths) != len(pool.Prefixes) {
		return nil, errors.New("enabled pool, count 1–16 and explicit lengths for all families required")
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
		for _, p := range a.Prefixes {
			used = append(used, netip.MustParsePrefix(p))
		}
	}
	slices.SortFunc(used, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	var out []string
	for _, text := range ranges.Prefixes() {
		poolBlock := netip.MustParsePrefix(text)
		family := "ipv6"
		if poolBlock.Addr().Is4() {
			family = "ipv4"
		}
		bits, ok := lengths[family]
		if !ok || bits < poolBlock.Bits() || bits > poolBlock.Addr().BitLen() {
			return nil, errors.New("delegated prefix length exceeds pool scope")
		}
		candidate := poolBlock.Addr()
		for n := 0; n < count; n++ {
			for _, occupied := range used {
				if !candidate.IsValid() {
					break
				}
				block := netip.PrefixFrom(candidate, bits)
				if block.Overlaps(occupied) {
					candidate = lastAddress(occupied).Next()
					if candidate.IsValid() {
						aligned := netip.PrefixFrom(candidate, bits).Masked()
						if candidate != aligned.Addr() {
							candidate = lastAddress(aligned).Next()
						}
					}
				}
			}
			if !candidate.IsValid() || !poolBlock.Contains(candidate) {
				return nil, errors.New("prefix pool exhausted; reserved ranges are not reused")
			}
			block := netip.PrefixFrom(candidate, bits)
			out = append(out, block.String())
			candidate = lastAddress(block).Next()
		}
	}
	return out, nil
}
