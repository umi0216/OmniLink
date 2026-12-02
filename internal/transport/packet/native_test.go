package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func nativeTestEcho(source, target string, reply bool) []byte {
	src, dst := netip.MustParseAddr(source), netip.MustParseAddr(target)
	h := 20
	if src.Is6() {
		h = 40
	}
	b := make([]byte, h+12)
	if h == 20 {
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[8] = 64
		b[9] = 1
		s, d := src.As4(), dst.As4()
		copy(b[12:16], s[:])
		copy(b[16:20], d[:])
		binary.BigEndian.PutUint16(b[10:12], internetChecksum(b[:20]))
		if !reply {
			b[h] = 8
		}
	} else {
		b[0] = 0x60
		binary.BigEndian.PutUint16(b[4:6], 12)
		b[6] = 58
		b[7] = 64
		s, d := src.As16(), dst.As16()
		copy(b[8:24], s[:])
		copy(b[24:40], d[:])
		b[h] = 128
		if reply {
			b[h] = 129
		}
	}
	binary.BigEndian.PutUint16(b[h+4:h+6], 71)
	binary.BigEndian.PutUint16(b[h+6:h+8], 3)
	copy(b[h+8:], "mesh")
	sum := internetChecksum(b[h:])
	if h == 40 {
		sum = TransportChecksum(b, h)
	}
	binary.BigEndian.PutUint16(b[h+2:h+4], sum)
	return b
}
func TestNativeEchoAuthorizationAndReplyTracking(t *testing.T) {
	for _, pair := range [][2]string{{"10.42.0.1", "10.42.0.2"}, {"fd42::1", "fd42::2"}} {
		revoked := false
		g := NewNativeGuard(func(f NativeFlow) error {
			if revoked || f.Source.String() != pair[0] || f.Destination.String() != pair[1] {
				return errors.New("denied")
			}
			return nil
		})
		request, reply := nativeTestEcho(pair[0], pair[1], false), nativeTestEcho(pair[1], pair[0], true)
		if g.Allow(reply, false) {
			t.Fatal("unsolicited echo accepted")
		}
		if !g.Allow(request, true) || !g.Allow(reply, false) {
			t.Fatal("echo failed")
		}
		if g.Allow(reply, true) || g.Allow(request, false) {
			t.Fatal("direction reversed")
		}
		malformed := append([]byte(nil), request...)
		malformed[len(malformed)-1] ^= 1
		if g.Allow(malformed, true) {
			t.Fatal("checksum bypass")
		}
		if g.Allow(nativeTestEcho(pair[1], pair[0], false), true) {
			t.Fatal("spoofed source")
		}
		revoked = true
		if g.Allow(request, true) || g.Allow(reply, false) {
			t.Fatal("revocation bypass")
		}
	}
}

func TestNativeQueueAdmissionDoesNotOpenReturnPath(t *testing.T) {
	for _, protocol := range []byte{1, 17, 6} {
		var request, reply []byte
		if protocol == 1 {
			request = nativeTestEcho("10.42.0.1", "10.42.0.2", false)
			reply = nativeTestEcho("10.42.0.2", "10.42.0.1", true)
		} else {
			request = guardTestPacket(protocol, "10.42.0.1", "10.42.0.2", false)
			reply = guardTestPacket(protocol, "10.42.0.2", "10.42.0.1", false)
			f, _ := ParseFlow(request)
			binary.BigEndian.PutUint16(reply[20:22], f.DestinationPort)
			binary.BigEndian.PutUint16(reply[22:24], f.SourcePort)
			offset := 26
			if protocol == 6 {
				reply[33] = 0x12
				offset = 36
			}
			reply[offset], reply[offset+1] = 0, 0
			binary.BigEndian.PutUint16(reply[offset:offset+2], TransportChecksum(reply, 20))
		}
		g := NewNativeGuard(func(NativeFlow) error { return nil })
		if !g.Check(request, true) {
			t.Fatalf("admission rejected protocol %d", protocol)
		}
		if g.Check(reply, false) || g.Allow(reply, false) {
			t.Fatal("queued unsent packet opened return path")
		}
		// Transit rechecks the same request after queueing. In particular a TCP
		// SYN check must not delete the live return association it just recorded.
		if !g.Allow(request, true) || !g.Check(request, true) || !g.Check(request, true) || !g.Allow(reply, false) {
			t.Fatalf("sent flow rejected protocol %d", protocol)
		}
	}
}

func BenchmarkNativeParse(b *testing.B) {
	p := guardTestPacket(17, "10.42.0.1", "10.42.0.2", false)
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		if _, ok := ParseNative(p); !ok {
			b.Fatal("invalid fixture")
		}
	}
}
