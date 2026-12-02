package packet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func optionTestPacket(b []byte) []byte {
	out := make([]byte, len(b)+16)
	copy(out, b[:40])
	out[6] = 0
	// Hop-by-Hop followed by Destination Options; each is eight bytes.
	copy(out[40:56], []byte{60, 0, 1, 4, 0, 0, 0, 0, b[6], 0, 2, 2, 7, 9, 0, 0})
	copy(out[56:], b[40:])
	binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
	return out
}
func optionTestError(b []byte) []byte {
	f, ok := ParseNativeOptions(b, true)
	if !ok {
		panic("bad fixture")
	}
	out := make([]byte, 40+8+f.HeaderLength+8)
	copy(out, b[:40])
	out[6] = 58
	copy(out[8:24], b[24:40])
	copy(out[24:40], b[8:24])
	binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
	out[40], out[41] = 1, 4
	copy(out[48:], b[:f.HeaderLength+8])
	binary.BigEndian.PutUint16(out[42:44], TransportChecksum(out, 40))
	return out
}
func TestIPv6OptionsCapabilityPolicyAndCorrelatedFeedback(t *testing.T) {
	for _, proto := range []byte{6, 17} {
		request := optionTestPacket(ipv6TestPacket(proto, "fd42::1", "fd42::2", false))
		reply := optionTestPacket(ipv6TestPacket(proto, "fd42::2", "fd42::1", true))
		before := append([]byte(nil), request...)
		parsed, ok := ParseNativeOptions(request, true)
		if !ok || parsed.HeaderLength != 56 || parsed.Protocol != proto || TransportChecksum(request, 56) != 0 {
			t.Fatal("upper layer not resolved", proto, parsed)
		}
		if _, ok := ParseNative(request); ok {
			t.Fatal("legacy parser gained options")
		}
		revoked := false
		check := func(f NativeFlow) error {
			if revoked || f.Source != parsed.Source || f.Destination != parsed.Destination || f.Protocol != proto || f.DestinationPort != parsed.DestinationPort {
				return errors.New("denied")
			}
			return nil
		}
		guard := NewNativeGuardOptions(check, true, true)
		if NewNativeGuardWithFeedback(check).Allow(request, true) {
			t.Fatal("unnegotiated options accepted")
		}
		if guard.Allow(reply, false) || !guard.Allow(request, true) || !guard.Allow(reply, false) || !bytes.Equal(before, request) {
			t.Fatal("reply isolation or transparency failed")
		}
		feedback := optionTestPacket(optionTestError(request))
		if !guard.Allow(feedback, false) {
			t.Fatal("option quote feedback rejected")
		}
		forged := append([]byte(nil), feedback...)
		// The quote's immutable option is changed but all checksums remain valid.
		forged[56+8+52] ^= 1
		forged[58], forged[59] = 0, 0
		binary.BigEndian.PutUint16(forged[58:60], TransportChecksum(forged, 56))
		if guard.Allow(forged, false) {
			t.Fatal("modified option quote accepted")
		}
		if NewNativeGuardOptions(check, true, true).Allow(feedback, false) {
			t.Fatal("cross-session feedback accepted")
		}
		revoked = true
		if guard.Allow(request, true) || guard.Allow(reply, false) || guard.Allow(feedback, false) {
			t.Fatal("options bypassed revocation")
		}
	}
}
func TestIPv6OptionsRejectMalformedChains(t *testing.T) {
	good := optionTestPacket(ipv6TestPacket(17, "fd42::1", "fd42::2", false))
	for name, edit := range map[string]func([]byte){
		"routing": func(p []byte) { p[48] = 43 }, "fragment": func(p []byte) { p[48] = 44 }, "AH": func(p []byte) { p[48] = 51 }, "ESP": func(p []byte) { p[48] = 50 },
		"duplicate-hop": func(p []byte) { p[40] = 0 }, "duplicate-destination": func(p []byte) { p[48] = 60 }, "oversized": func(p []byte) { p[41] = 16 },
		"truncated-tlv": func(p []byte) { p[51] = 99 }, "discard-option": func(p []byte) { p[50] = 0x42 }, "mutable-option": func(p []byte) { p[50] = 0x22 },
		"nonzero-padding": func(p []byte) { p[44] = 1 }, "jumbo": func(p []byte) { p[4], p[5] = 0, 0 }, "zero-checksum": func(p []byte) { p[62], p[63] = 0, 0 },
		"bad-upper-checksum": func(p []byte) { p[len(p)-1] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			p := append([]byte(nil), good...)
			edit(p)
			if _, ok := ParseNativeOptions(p, true); ok {
				t.Fatal("accepted malformed extension")
			}
		})
	}
	for n := 0; n < len(good); n++ {
		if _, ok := ParseNativeOptions(good[:n], true); ok {
			t.Fatal("accepted truncated packet", n)
		}
	}
}
func FuzzNativeIPv6Options(f *testing.F) {
	f.Add(optionTestPacket(ipv6TestPacket(17, "fd42::1", "fd42::2", false)))
	f.Add(optionTestPacket(optionTestError(optionTestPacket(ipv6TestPacket(17, "fd42::1", "fd42::2", false)))))
	f.Fuzz(func(t *testing.T, b []byte) {
		flow, ok := ParseNativeOptions(b, true)
		if ok && (flow.HeaderLength < 20 || flow.HeaderLength+8 > len(b)) {
			t.Fatal("invalid bounded flow")
		}
		guard := NewNativeGuardOptions(func(NativeFlow) error { return nil }, true, true)
		guard.Allow(b, true)
		guard.Allow(b, false)
	})
}

func TestIPv6OptionsEchoRequiresMatchingRequest(t *testing.T) {
	request := optionTestPacket(nativeTestEcho("fd42::1", "fd42::2", false))
	reply := optionTestPacket(nativeTestEcho("fd42::2", "fd42::1", true))
	g := NewNativeGuardOptions(func(NativeFlow) error { return nil }, false, true)
	if g.Allow(reply, false) || !g.Allow(request, true) || !g.Allow(reply, false) {
		t.Fatal("echo request/reply options mismatch")
	}
}
