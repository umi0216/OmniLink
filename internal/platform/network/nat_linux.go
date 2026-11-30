//go:build linux

package network

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"slices"

	"github.com/ti-mo/conntrack"
)

func natTable(s NATSpec) string {
	h := sha256.Sum256([]byte(s.Overlay + "\x00" + s.Interface + "\x00" + s.Family))
	return "omnilink_n_" + hex.EncodeToString(h[:12])
}
func natLabel(s NATSpec, token string) []byte {
	h := sha256.Sum256([]byte("omnilink-nat-label-v1\x00" + token + "\x00" + natTable(s)))
	return h[:16]
}
func labelExpression(label []byte) any {
	var indices []any
	wordBytes := bits.UintSize / 8
	for offset := 0; offset < len(label); offset += wordBytes {
		var word uint64
		if wordBytes == 8 {
			word = binary.NativeEndian.Uint64(label[offset:])
		} else {
			word = uint64(binary.NativeEndian.Uint32(label[offset:]))
		}
		for bit := 0; bit < bits.UintSize; bit++ {
			if word&(uint64(1)<<bit) != 0 {
				indices = append(indices, offset*8+bit)
			}
		}
	}
	if len(indices) == 0 {
		return nftObject{"&": []any{0, 1}}
	}
	if len(indices) == 1 {
		return indices[0]
	}
	// The JSON binary-expression contract takes exactly two operands. Newer
	// nft versions accept a variadic extension, but deployed 1.0.x rejects it.
	var expression any = indices[0]
	for _, index := range indices[1:] {
		expression = nftObject{"|": []any{expression, index}}
	}
	return expression
}
func natObjects(s NATSpec, token string) []nftObject {
	table := natTable(s)
	label := labelExpression(natLabel(s, token))
	ip := "ip"
	if s.Family == "ipv6" {
		ip = "ip6"
	}
	objects := []nftObject{{"table": nftObject{"family": "inet", "name": table, "comment": tag(token)}}}
	for _, c := range []struct {
		name, kind string
		priority   int
	}{{"translate", "nat", 100}, {"verify", "filter", 101}} {
		objects = append(objects, nftObject{"chain": nftObject{"family": "inet", "table": table, "name": c.name, "type": c.kind, "hook": "postrouting", "prio": c.priority, "policy": "accept"}})
	}
	rule := func(chain string, expr []any) {
		objects = append(objects, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": chain, "expr": expr}})
	}
	for _, p := range s.Policies {
		for _, proto := range p.Networks {
			base := []any{nftMatch(nftMeta("iifname"), s.Overlay, "=="), nftMatch(nftMeta("oifname"), s.Interface, "=="), nftMatch(nftObject{"ct": nftObject{"key": "direction"}}, "original", "==")}
			scope := func(original bool) []any {
				expr := append([]any{}, base...)
				var source any = nftPayload(ip, "saddr")
				if original {
					source = nftObject{"ct": nftObject{"key": ip + " saddr", "dir": "original"}}
				}
				expr = append(expr, nftMatch(source, nftSet(nftPrefixes(p.Sources, s.Family == "ipv6")), "=="), nftMatch(nftPayload(ip, "daddr"), nftSet(nftPrefixes(p.Destinations, s.Family == "ipv6")), "=="))
				if proto == "icmp" {
					icmp := "icmp"
					if s.Family == "ipv6" {
						icmp = "icmpv6"
					}
					expr = append(expr, nftMatch(nftPayload(icmp, "type"), "echo-request", "=="), nftMatch(nftPayload(icmp, "code"), 0, "=="))
				} else {
					if len(p.Ports) == 0 {
						expr = append(expr, nftMatch(nftPayload(proto, "dport"), 0, "!="))
					} else {
						ps := make([]any, len(p.Ports))
						for i, p := range p.Ports {
							ps[i] = p
						}
						expr = append(expr, nftMatch(nftPayload(proto, "dport"), nftSet(ps), "=="))
					}
				}
				return expr
			}
			translate := scope(false)
			translate = append(translate, nftMatch(nftObject{"ct": nftObject{"key": "label"}}, labelExpression(make([]byte, 16)), "=="), nftObject{"mangle": nftObject{"key": nftObject{"ct": nftObject{"key": "label"}}, "value": label}}, nftObject{"masquerade": nil})
			rule("translate", translate)
			allow := scope(true)
			allow = append(allow, nftMatch(nftObject{"ct": nftObject{"key": "label"}}, label, "=="), nftMatch(nftObject{"ct": nftObject{"key": "status"}}, "snat", "in"), nftObject{"accept": nil})
			rule("verify", allow)
			rule("verify", append(scope(true), nftObject{"drop": nil}))
		}
	}
	return objects
}
func (l *Linux) checkNAT(ctx context.Context, s NATSpec) error {
	exists, err := l.nftTableExists(ctx, natTable(s))
	if err != nil {
		return err
	}
	if exists {
		return errors.New("NAT table already exists")
	}
	iface, err := net.InterfaceByName(s.Interface)
	if err != nil {
		return err
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return err
	}
	usable := false
	for _, address := range addresses {
		p, err := netip.ParsePrefix(address.String())
		if err == nil && p.Addr().Is6() == (s.Family == "ipv6") && !p.Addr().IsLinkLocalUnicast() && !p.Addr().IsLoopback() && !p.Addr().IsUnspecified() {
			usable = true
		}
	}
	if !usable {
		return errors.New("NAT interface has no usable address for selected family")
	}
	commands := []nftObject{}
	for _, o := range natObjects(s, "plan-only") {
		commands = append(commands, nftObject{"add": o})
	}
	input, _ := json.Marshal(nftObject{"nftables": commands})
	_, err = l.nftRun(ctx, input, "-c", "-j", "-f", "-")
	return err
}
func natFlowAllowed(s NATSpec, f conntrack.Flow) bool {
	if !f.Status.SrcNAT() || !f.Status.SrcNATDone() {
		return false
	}
	v6 := s.Family == "ipv6"
	if f.TupleOrig.IP.SourceAddress.Is6() != v6 || f.TupleOrig.IP.DestinationAddress.Is6() != v6 || f.TupleReply.IP.SourceAddress.Is6() != v6 || f.TupleReply.IP.DestinationAddress.Is6() != v6 || f.TupleOrig.Proto.Protocol != f.TupleReply.Proto.Protocol {
		return false
	}
	for _, p := range s.Policies {
		if !addressCovered(p.Sources, f.TupleOrig.IP.SourceAddress) || !addressCovered(p.Destinations, f.TupleOrig.IP.DestinationAddress) || !addressCovered(p.Destinations, f.TupleReply.IP.SourceAddress) {
			continue
		}
		protocol := ""
		switch f.TupleOrig.Proto.Protocol {
		case 6:
			protocol = "tcp"
		case 17:
			protocol = "udp"
		case 1, 58:
			protocol = "icmp"
		}
		if !slices.Contains(p.Networks, protocol) {
			continue
		}
		if protocol == "icmp" {
			return f.TupleOrig.Proto.ICMPCode == 0 && (v6 && f.TupleOrig.Proto.Protocol == 58 && f.TupleOrig.Proto.ICMPType == 128 || !v6 && f.TupleOrig.Proto.Protocol == 1 && f.TupleOrig.Proto.ICMPType == 8)
		}
		if len(p.Ports) == 0 || slices.Contains(p.Ports, f.TupleOrig.Proto.DestinationPort) && slices.Contains(p.Ports, f.TupleReply.Proto.SourcePort) {
			return true
		}
	}
	return false
}
func addressCovered(prefixes []string, a netip.Addr) bool {
	for _, text := range prefixes {
		p, err := netip.ParsePrefix(text)
		if err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}
func (l *Linux) removeNAT(ctx context.Context, token string, r Resource) error {
	s, err := spec[NATSpec](r)
	if err != nil {
		return err
	}
	if err = l.inspectNFTObjects(ctx, natTable(s), "", natObjects(s, token), false); err != nil {
		return err
	}
	// The transaction has already quiesced its owned TUN gates. Remove the
	// translation before deleting mappings so cleanup cannot renew a NAT flow.
	exists, err := l.nftTableExists(ctx, natTable(s))
	if err != nil {
		return err
	}
	if exists {
		if _, err = l.nftRun(ctx, []byte("delete table inet "+natTable(s)+"\n"), "-f", "-"); err != nil {
			return err
		}
	}
	return deleteOwnedConntrack(ctx, natLabel(s, token), func(f conntrack.Flow) bool { return natFlowAllowed(s, f) })
}
