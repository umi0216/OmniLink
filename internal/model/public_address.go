package model

import (
	"net/netip"
	"slices"
)

// PublicAddressExclusions is the shared exit policy for kernel and userspace
// executors. It is a conservative product policy, not an Internet allocation DB.
// Return a copy so an executor cannot change another executor's policy.
func PublicAddressExclusions() []netip.Prefix { return slices.Clone(publicAddressExclusions) }

var publicIPv6Range = netip.MustParsePrefix("2000::/3")
var publicAddressExclusions = func() []netip.Prefix {
	raw := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3", "2001:db8::/32", "2001::/32", "2002::/16", "3fff::/20"}
	out := make([]netip.Prefix, len(raw))
	for i, text := range raw {
		out[i] = netip.MustParsePrefix(text)
	}
	return out
}()

func PublicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is6() && !publicIPv6Range.Contains(ip) {
		return false
	}
	for _, p := range publicAddressExclusions {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func PublicPrefix(p netip.Prefix) bool {
	if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || !PublicAddress(p.Addr()) || p.Addr().Is6() && p.Bits() < 3 {
		return false
	}
	for _, blocked := range publicAddressExclusions {
		if p.Overlaps(blocked) {
			return false
		}
	}
	return true
}
