package packet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

func ipv6TestPacket(proto byte, source, target string, reply bool) []byte {
	v4 := guardTestPacket(proto, "10.40.0.2", "8.8.8.8", false)
	if reply {
		v4 = guardTestPacket(proto, "8.8.8.8", "10.40.0.2", false)
	}
	p := make([]byte, len(v4)+20)
	p[0], p[6], p[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
	a, b := netip.MustParseAddr(source).As16(), netip.MustParseAddr(target).As16()
	copy(p[8:24], a[:])
	copy(p[24:40], b[:])
	copy(p[40:], v4[20:])
	off := 56
	if proto == 17 {
		off = 46
	}
	p[off], p[off+1] = 0, 0
	pseudo := make([]byte, 40)
	copy(pseudo, p[8:40])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(p)-40))
	pseudo[39] = proto
	sum := ^checksum.Checksum(p[40:], checksum.Checksum(pseudo, 0))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(p[off:off+2], sum)
	return p
}

func TestIPv6GuardChecksMultipleSourcesAndIsolatesReplies(t *testing.T) {
	const target = "2606:4700:4700::1111"
	for _, proto := range []byte{6, 17} {
		revoked := false
		check := func(s netip.Addr, _, addr string) error {
			if revoked || !netip.MustParsePrefix("fd42:40::/64").Contains(s) || addr != "["+target+"]:443" {
				return errors.New("denied")
			}
			return nil
		}
		g, other := NewEgressGuard(check), NewEgressGuard(check)
		for _, s := range []string{"fd42:40::2", "fd42:40::3"} {
			request, response := ipv6TestPacket(proto, s, target, false), ipv6TestPacket(proto, target, s, true)
			original := append([]byte(nil), request...)
			if g.Allow(response, false) || !g.Allow(request, true) || !bytes.Equal(original, request) || !g.Allow(response, false) || other.Allow(response, false) {
				t.Fatal("IPv6 flow/reply isolation", proto, s)
			}
		}
		if g.Allow(ipv6TestPacket(proto, "fd42:41::2", target, false), true) {
			t.Fatal("forged source")
		}
		revoked = true
		if g.Allow(ipv6TestPacket(proto, target, "fd42:40::2", true), false) {
			t.Fatal("revoked reply")
		}
	}
}

func TestIPv6ParserRejectsUnsupportedSemantics(t *testing.T) {
	for name, mutate := range map[string]func([]byte) []byte{
		"zero UDP checksum": func(p []byte) []byte { p[46], p[47] = 0, 0; return p },
		"corrupt checksum":  func(p []byte) []byte { p[len(p)-1] ^= 1; return p },
		"bad length":        func(p []byte) []byte { p[5]++; return p },
		"jumbogram":         func(p []byte) []byte { p[4], p[5] = 0, 0; return p },
		"fragment":          func(p []byte) []byte { p[6] = 44; return p },
		"hop options":       func(p []byte) []byte { p[6] = 0; return p },
		"routing header":    func(p []byte) []byte { p[6] = 43; return p },
		"ICMPv6":            func(p []byte) []byte { p[6] = 58; return p },
		"oversize":          func(p []byte) []byte { return append(p, make([]byte, IPv6MTU)...) },
		"mapped source":     func(p []byte) []byte { return ipv6TestPacket(17, "::ffff:10.40.0.2", "2606:4700:4700::1111", false) },
	} {
		t.Run(name, func(t *testing.T) {
			p := mutate(ipv6TestPacket(17, "fd42:40::2", "2606:4700:4700::1111", false))
			if _, ok := ParseFlow(p); ok {
				t.Fatal("unsupported IPv6 accepted")
			}
		})
	}
	valid := ipv6TestPacket(17, "fd42:40::2", "2606:4700:4700::1111", false)
	for n := 0; n < len(valid); n++ {
		if _, ok := ParseFlow(valid[:n]); ok {
			t.Fatal("truncated packet accepted", n)
		}
	}
}
