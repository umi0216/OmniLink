package packet

import (
	"encoding/binary"
	"net/netip"
)

// ipv6Upper recognizes a bounded, immutable options subset. It never follows a
// Routing Header or reassembles fragments. Unknown discard/ICMP-action options,
// mutable options, jumbo payloads and duplicate/out-of-order headers fail closed.
// A quoted packet may end after the upper-layer header; its declared IP length
// still bounds every extension read.
func ipv6Upper(b []byte, options, quoted bool) (Flow, bool) {
	var f Flow
	if len(b) < 40 || b[0]>>4 != 6 {
		return f, false
	}
	total := 40 + int(binary.BigEndian.Uint16(b[4:6]))
	if total > IPv6MTU || total < 48 || !quoted && total != len(b) || quoted && len(b) > total {
		return f, false
	}
	f = Flow{HeaderLength: 40, Protocol: b[6], Source: netip.AddrFrom16([16]byte(b[8:24])), Destination: netip.AddrFrom16([16]byte(b[24:40]))}
	if f.Source.Is4In6() || f.Destination.Is4In6() {
		return Flow{}, false
	}
	seenDestination := false
	for f.Protocol == 0 || f.Protocol == 60 {
		if !options || f.Protocol == 0 && f.HeaderLength != 40 || f.Protocol == 60 && seenDestination || f.HeaderLength+8 > len(b) {
			return Flow{}, false
		}
		if f.Protocol == 60 {
			seenDestination = true
		}
		h := b[f.HeaderLength:]
		size := (int(h[1]) + 1) * 8
		if f.HeaderLength+size > len(b) || f.HeaderLength+size > total || f.HeaderLength+size > 168 {
			return Flow{}, false
		}
		for i := 2; i < size; {
			typ := h[i]
			if typ == 0 {
				i++
				continue
			}
			if i+2 > size || i+2+int(h[i+1]) > size || typ&0xe0 != 0 {
				return Flow{}, false
			}
			n := int(h[i+1])
			if typ == 1 {
				for _, v := range h[i+2 : i+2+n] {
					if v != 0 {
						return Flow{}, false
					}
				}
			}
			if typ == 5 && n != 2 {
				return Flow{}, false
			} // Router Alert has a two-byte value.
			i += 2 + n
		}
		f.Protocol = h[0]
		f.HeaderLength += size
	}
	if f.HeaderLength+8 > len(b) || f.Protocol != 6 && f.Protocol != 17 && f.Protocol != 58 {
		return Flow{}, false
	}
	return f, true
}
