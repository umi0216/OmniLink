//go:build linux

package network

// The local output guard survives a dead TUN worker and even loss of its route.
// It never accepts an arbitrary established connection: permission is checked
// on each packet, and a pre-existing application socket cannot escape capture.
func captureObjects(s GuardSpec, table string, serviceUID int) []nftObject {
	if s.Capture.Scope == "sources" {
		return sourceCaptureObjects(s, table)
	}
	o := []nftObject{{"chain": nftObject{"family": "inet", "table": table, "name": "capture", "type": "filter", "hook": "output", "prio": 300, "policy": "accept"}}}
	rule := func(expr ...any) {
		o = append(o, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": "capture", "expr": expr}})
	}
	ret := nftObject{"return": nil}
	rule(nftMatch(nftMeta("skuid"), serviceUID, "=="), ret)
	if s.Capture.UID != nil {
		rule(nftMatch(nftMeta("skuid"), *s.Capture.UID, "!="), ret)
	}
	// Local sockets remain reachable; this does not allow packets onto a LAN.
	rule(nftMatch(nftMeta("oifname"), "lo", "=="), ret)
	for _, ipv6 := range []bool{false, true} {
		prefixes := nftPrefixes(s.Capture.Bypass, ipv6)
		if len(prefixes) > 0 {
			ip := "ip"
			if ipv6 {
				ip = "ip6"
			}
			rule(nftMatch(nftPayload(ip, "daddr"), nftSet(prefixes), "=="), ret)
		}
	}
	// Link maintenance has no arbitrary Internet target. Keep neighbor discovery
	// and broadcast DHCP operational without exempting every root-owned socket.
	rule(nftMatch(nftPayload("ip6", "hoplimit"), 255, "=="), nftMatch(nftPayload("icmpv6", "type"), nftSet([]any{"nd-router-solicit", "nd-router-advert", "nd-neighbor-solicit", "nd-neighbor-advert"}), "=="), nftMatch(nftPayload("icmpv6", "code"), 0, "=="), ret)
	rule(nftMatch(nftPayload("ip", "daddr"), "255.255.255.255", "=="), nftMatch(nftPayload("udp", "sport"), 68, "=="), nftMatch(nftPayload("udp", "dport"), 67, "=="), ret)
	rule(nftMatch(nftPayload("ip6", "daddr"), "ff02::1:2", "=="), nftMatch(nftPayload("udp", "sport"), 546, "=="), nftMatch(nftPayload("udp", "dport"), 547, "=="), ret)
	rule(nftMatch(nftMeta("oifname"), s.Interface, "=="), ret)
	for _, peer := range s.Capture.Peers {
		for _, v6 := range []bool{false, true} {
			prefixes := nftPrefixes(peer.Sources, v6)
			if len(prefixes) == 0 {
				continue
			}
			ip := "ip"
			if v6 {
				ip = "ip6"
			}
			rule(nftMatch(nftMeta("oifname"), peer.Interface, "=="), nftMatch(nftPayload(ip, "saddr"), nftSet(prefixes), "=="), ret)
		}
	}
	rule(nftObject{"drop": nil})
	return o
}
