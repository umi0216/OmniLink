package connectivity

import (
	"encoding/binary"
	"net/netip"
)

// Common current packet contract. Protocols keep independent encodings and
// fragmentation, while admission proves this complete inner IP MTU.
const packetTransportMTU = 1280

func packetAddresses(p []byte) (netip.Addr, netip.Addr, bool) {
	var src, dst netip.Addr
	if len(p) < 20 || len(p) > packetTransportMTU {
		return src, dst, false
	}
	switch p[0] >> 4 {
	case 4:
		h := int(p[0]&15) * 4
		if h < 20 || h > len(p) || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
			return src, dst, false
		}
		src, dst = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	case 6:
		if len(p) < 40 || int(binary.BigEndian.Uint16(p[4:6]))+40 != len(p) {
			return src, dst, false
		}
		src, dst = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
	default:
		return src, dst, false
	}
	return src, dst, !src.Is4In6() && !dst.Is4In6()
}
