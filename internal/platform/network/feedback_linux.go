//go:build linux

package network

import "net/netip"

// Kernel feedback requires the original authorized connection, not just an
// outer ICMP packet addressed to this node. Userspace additionally correlates
// the quote to a recent packet of this precise authenticated session.
func feedbackRules(s GuardSpec, iface string, ipv6 bool) [][]any {
	ip, icmp := "ip", "icmp"
	types := []any{"destination-unreachable", "time-exceeded", "parameter-problem"}
	if ipv6 {
		ip, icmp = "ip6", "icmpv6"
		types = []any{"destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem"}
	}
	ct := func(key string) nftObject {
		return nftObject{"ct": nftObject{"key": key, "dir": "original"}}
	}
	var out [][]any
	for _, protocol := range s.Networks {
		if protocol != "tcp" && protocol != "udp" {
			continue
		}
		expr := []any{
			nftMatch(nftMeta(iface), "@live", "=="),

			nftMatch(nftObject{"ct": nftObject{"key": "state"}}, "related", "in"),
			nftMatch(nftObject{"ct": nftObject{"key": "direction"}}, "reply", "=="),
			nftMatch(nftPayload(icmp, "type"), nftSet(types), "=="),
			nftMatch(nftPayload(ip, "saddr"), nftSet(nftPrefixes(s.Destinations, ipv6)), "=="),
			nftMatch(nftPayload(ip, "daddr"), nftSet(nftPrefixes(s.Sources, ipv6)), "=="),
			nftMatch(ct("saddr"), nftSet(feedbackAddressRanges(s.Sources, ipv6)), "=="),
			nftMatch(ct("daddr"), nftSet(feedbackAddressRanges(s.Destinations, ipv6)), "=="),
			nftMatch(nftObject{"ct": nftObject{"key": "protocol"}}, protocol, "=="),
		}
		if len(s.Ports) > 0 {
			ports := make([]any, len(s.Ports))
			for i, p := range s.Ports {
				ports[i] = p
			}
			expr = append(expr, nftMatch(ct("proto-dst"), nftSet(ports), "=="))
		} else {
			expr = append(expr, nftMatch(ct("proto-dst"), 0, "!="))
		}
		expr = append(expr, nftObject{"accept": nil})
		out = append(out, expr)
	}
	return out
}

// Explicit ranges avoid nft 1.0.x misencoding a CIDR mask on a conntrack
// address expression. Verify the exact resulting range in the owned ruleset.
func feedbackAddressRanges(prefixes []string, v6 bool) []any {
	var out []any
	for _, text := range prefixes {
		p := netip.MustParsePrefix(text)
		if p.Addr().Is6() != v6 {
			continue
		}
		if p.Bits() == p.Addr().BitLen() {
			out = append(out, p.Addr().String())
			continue
		}
		end := p.Addr().As16()
		start := 0
		if !v6 {
			start = 96
		}
		for bit := start + p.Bits(); bit < 128; bit++ {
			end[bit/8] |= 1 << uint(7-bit%8)
		}
		last := netip.AddrFrom16(end)
		if !v6 {
			last = last.Unmap()
		}
		out = append(out, nftObject{"range": []any{p.Addr().String(), last.String()}})
	}
	return out
}
