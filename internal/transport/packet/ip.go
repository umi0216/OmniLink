package packet

import (
	"encoding/binary"
	"net/netip"
)

// Flow is the validated TCP/UDP subset implemented by the userspace executor.
// It is not a general IP routing parser. IPv6 extension headers, fragmentation,
// ICMP and jumbograms require separate semantics and are explicitly unsupported.
type Flow struct {
	Source, Destination         netip.Addr
	SourcePort, DestinationPort uint16
	Protocol, TCPFlags          byte
	HeaderLength                int
}

const IPv6MTU = 1280

func internetChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) > 1 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

// TransportChecksum includes the appropriate IP pseudo-header; b must have
// been checked for the indicated base header length by the caller.
func TransportChecksum(b []byte, headerLength int) uint16 {
	// Both pseudo headers have even length, so their sums can be combined
	// without copying the transport payload (including an odd trailing byte).
	var pseudo [40]byte
	var header []byte
	switch {
	case headerLength == 20 && len(b) >= 20:
		copy(pseudo[:8], b[12:20])
		pseudo[9] = b[9]
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(b)-20))
		header = pseudo[:12]
	case headerLength >= 40 && len(b) >= headerLength:
		f, ok := ipv6Upper(b, true, false)
		if !ok || f.HeaderLength != headerLength {
			return 1
		}
		copy(pseudo[:32], b[8:40])
		pseudo[39] = f.Protocol
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(b)-headerLength))
		header = pseudo[:]
	default:
		return 1
	}
	sum := uint32(^internetChecksum(header)) + uint32(^internetChecksum(b[headerLength:]))
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ParseFlow(b []byte) (Flow, bool) {
	var f Flow
	if len(b) < 28 {
		return f, false
	}
	switch b[0] >> 4 {
	case 4:
		if b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || binary.BigEndian.Uint16(b[6:8])&0xbfff != 0 || internetChecksum(b[:20]) != 0 {
			return f, false
		}
		f.HeaderLength, f.Protocol = 20, b[9]
		f.Source, f.Destination = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	case 6:
		if len(b) < 48 || len(b) > IPv6MTU || int(binary.BigEndian.Uint16(b[4:6])) != len(b)-40 {
			return f, false
		}
		f.HeaderLength, f.Protocol = 40, b[6]
		f.Source, f.Destination = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		if f.Source.Is4In6() || f.Destination.Is4In6() {
			return f, false
		}
	default:
		return f, false
	}
	return parseTransport(b, f)
}

func parseTransport(b []byte, f Flow) (Flow, bool) {
	if f.HeaderLength+8 > len(b) {
		return f, false
	}
	t := b[f.HeaderLength:]
	zeroUDP := false
	switch f.Protocol {
	case 6:
		if len(t) < 20 || int(t[12]>>4)*4 < 20 || int(t[12]>>4)*4 > len(t) {
			return f, false
		}
		f.TCPFlags = t[13]
	case 17:
		if int(binary.BigEndian.Uint16(t[4:6])) != len(t) {
			return f, false
		}
		zeroUDP = binary.BigEndian.Uint16(t[6:8]) == 0
		if f.Source.Is6() && zeroUDP {
			return f, false
		}
	default:
		return f, false
	}
	if !zeroUDP && TransportChecksum(b, f.HeaderLength) != 0 {
		return f, false
	}
	f.SourcePort, f.DestinationPort = binary.BigEndian.Uint16(t[:2]), binary.BigEndian.Uint16(t[2:4])
	return f, f.SourcePort != 0 && f.DestinationPort != 0
}

// IPv4Flow remains a strict family-specific parser for IPv4-only callers.
func IPv4Flow(b []byte) (netip.Addr, netip.Addr, byte, bool) {
	f, ok := ParseFlow(b)
	return f.Source, f.Destination, f.Protocol, ok && f.Source.Is4()
}
