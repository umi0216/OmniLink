package packet

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func feedbackTestError(p []byte, typ, code byte) []byte {
	f, ok := ParseFlow(p)
	if !ok {
		panic("invalid fixture")
	}
	h := f.HeaderLength
	b := make([]byte, h+8+h+8)
	copy(b, p[:h])
	if h == 20 {
		b[9] = 1
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		copy(b[12:16], p[16:20])
		copy(b[16:20], p[12:16])
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:12], internetChecksum(b[:20]))
	} else {
		b[6] = 58
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		copy(b[8:24], p[24:40])
		copy(b[24:40], p[8:24])
	}
	b[h], b[h+1] = typ, code
	copy(b[h+8:], p[:h+8])
	feedbackTestChecksum(b)
	return b
}
func feedbackTestChecksum(b []byte) {
	h := 20
	if b[0]>>4 == 6 {
		h = 40
	}
	b[h+2], b[h+3] = 0, 0
	sum := internetChecksum(b[h:])
	if h == 40 {
		sum = TransportChecksum(b, h)
	}
	binary.BigEndian.PutUint16(b[h+2:h+4], sum)
}
func TestEndpointFeedbackAuthorizationAndCorrelation(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, proto := range []byte{6, 17} {
			p := guardTestPacket(proto, "10.42.0.1", "10.42.0.2", false)
			typ, code := byte(3), byte(3)
			if v6 {
				p = ipv6TestPacket(proto, "fd42::1", "fd42::2", false)
				typ, code = 1, 4
			}
			f, _ := ParseFlow(p)
			revoked := false
			check := func(n NativeFlow) error {
				if revoked || n.Source != f.Source || n.Destination != f.Destination || n.DestinationPort != f.DestinationPort || n.Protocol != proto {
					return errors.New("denied")
				}
				return nil
			}
			g := NewNativeGuardWithFeedback(check)
			errPacket := feedbackTestError(p, typ, code)
			if g.Allow(errPacket, false) || !g.Check(p, true) || g.Allow(errPacket, false) {
				t.Fatal("unsent flow admitted error")
			}
			if !g.Allow(p, true) || !g.Check(errPacket, false) || !g.Allow(errPacket, false) {
				t.Fatal("correlated feedback rejected", v6, proto)
			}
			if g.Allow(errPacket, true) {
				t.Fatal("wrong direction accepted")
			}
			old := NewNativeGuard(check)
			old.Allow(p, true)
			if old.Allow(errPacket, false) {
				t.Fatal("unnegotiated feedback accepted")
			}
			other := NewNativeGuardWithFeedback(check)
			if other.Allow(errPacket, false) {
				t.Fatal("cross-session feedback accepted")
			}
			forged := append([]byte(nil), errPacket...)
			forged[f.HeaderLength+8+f.HeaderLength+7] ^= 1
			feedbackTestChecksum(forged)
			if g.Allow(forged, false) {
				t.Fatal("quote mutation accepted")
			}
			forged = append([]byte(nil), errPacket...)
			index := 15
			if v6 {
				index = 23
			}
			forged[index] ^= 1
			if !v6 {
				forged[10], forged[11] = 0, 0
				binary.BigEndian.PutUint16(forged[10:12], internetChecksum(forged[:20]))
			}
			feedbackTestChecksum(forged)
			if g.Allow(forged, false) {
				t.Fatal("unowned router source accepted")
			}
			revoked = true
			if g.Allow(errPacket, false) {
				t.Fatal("revocation bypass")
			}
			revoked = false
			g.feedback.now = func() time.Time { return time.Now().Add(time.Minute) }
			if g.Allow(errPacket, false) {
				t.Fatal("stale quote accepted")
			}
		}
	}
}
func TestEndpointFeedbackTypesAndBounds(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		p := guardTestPacket(17, "10.42.0.1", "10.42.0.2", false)
		types := [][2]byte{{3, 3}, {3, 4}, {11, 0}, {11, 1}, {12, 0}}
		if v6 {
			p = ipv6TestPacket(17, "fd42::1", "fd42::2", false)
			types = [][2]byte{{1, 4}, {2, 0}, {3, 0}, {4, 0}}
		}
		g := NewNativeGuardWithFeedback(func(NativeFlow) error { return nil })
		g.Allow(p, true)
		for _, pair := range types {
			b := feedbackTestError(p, pair[0], pair[1])
			if !g.Allow(b, false) {
				t.Fatal("error type rejected", v6, pair)
			}
			b[len(b)-1] ^= 1
			if g.Allow(b, false) {
				t.Fatal("bad checksum")
			}
		}
		for _, pair := range [][2]byte{{5, 0}, {137, 0}, {3, 255}, {2, 255}} {
			if g.Allow(feedbackTestError(p, pair[0], pair[1]), false) {
				t.Fatal("unsupported error")
			}
		}
	}
	h := newFeedbackHistory()
	for i := 0; i < 2048; i++ {
		p := guardTestPacket(6, "10.42.0.1", "10.42.0.2", false)
		binary.BigEndian.PutUint32(p[24:28], uint32(i))
		f, _ := quotedFlow(p[:28])
		h.record(p, f)
	}
	if len(h.entries) != 1024 {
		t.Fatal("unbounded feedback history", len(h.entries))
	}
}
func FuzzNativeFeedbackParser(f *testing.F) {
	p := guardTestPacket(17, "10.42.0.1", "10.42.0.2", false)
	f.Add(feedbackTestError(p, 3, 3))
	f.Add(feedbackTestError(ipv6TestPacket(17, "fd42::1", "fd42::2", false), 1, 4))
	f.Fuzz(func(t *testing.T, b []byte) {
		g := NewNativeGuardWithFeedback(func(NativeFlow) error { return nil })
		g.Allow(b, false)
		g.Check(b, true)
	})
}
