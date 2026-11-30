//go:build linux

package network

func guardFamily(s GuardSpec) string {
	if s.Frame != nil {
		return "netdev"
	}
	return "inet"
}
func frameGateObjects(s GuardSpec, token string) []nftObject {
	table := guardTable(s)
	family := "netdev"
	objects := []nftObject{{"table": nftObject{"family": family, "name": table, "comment": tag(token)}}, {"set": nftObject{"family": family, "table": table, "name": "live", "type": "ifname", "size": 1, "flags": []string{"timeout"}}}}
	for _, direction := range []string{"ingress", "egress"} {
		iface := "iifname"
		macs := make([]any, 0, len(s.Frame.RemoteMACs))
		for _, m := range s.Frame.RemoteMACs {
			macs = append(macs, m)
		}
		if direction == "egress" {
			iface = "oifname"
			macs = []any{s.Frame.LocalMAC}
		}
		objects = append(objects, nftObject{"chain": nftObject{"family": family, "table": table, "name": direction, "type": "filter", "hook": direction, "dev": s.Interface, "prio": -500, "policy": "drop"}})
		objects = append(objects, nftObject{"rule": nftObject{"family": family, "table": table, "chain": direction, "expr": []any{nftMatch(nftMeta(iface), "@live", "=="), nftMatch(nftPayload("ether", "saddr"), nftSet(macs), "=="), nftObject{"accept": nil}}}})
	}
	return objects
}
