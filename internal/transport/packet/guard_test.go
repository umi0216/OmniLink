package packet

import (
	"bytes"
	"encoding/binary"
	"errors"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"net/netip"
	"stunturn/internal/model"
	"sync/atomic"
	"testing"
	"time"
)

func guardTestPacket(protocol byte, source, dest string, zeroUDP bool) []byte {
	headerLength := 20
	if protocol == 17 {
		headerLength = 8
	}
	p := make([]byte, 20+headerLength+3)
	p[0], p[8], p[9] = 0x45, 64, protocol
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	src, dst := netip.MustParseAddr(source).As4(), netip.MustParseAddr(dest).As4()
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	binary.BigEndian.PutUint16(p[10:12], ^checksum.Checksum(p[:20], 0))
	binary.BigEndian.PutUint16(p[20:22], 12345)
	binary.BigEndian.PutUint16(p[22:24], 443)
	if source == "8.8.8.8" {
		binary.BigEndian.PutUint16(p[20:22], 443)
		binary.BigEndian.PutUint16(p[22:24], 12345)
	}
	copy(p[20+headerLength:], []byte{1, 2, 3})
	off := 36
	if protocol == 17 {
		binary.BigEndian.PutUint16(p[24:26], uint16(len(p)-20))
		off = 26
	} else {
		p[32] = 5 << 4
		p[33] = 0x02
		if source == "8.8.8.8" {
			p[33] = 0x12
		}
	}
	if !zeroUDP {
		pseudo := append(append([]byte{}, p[12:20]...), 0, protocol, 0, byte(len(p)-20))
		binary.BigEndian.PutUint16(p[off:off+2], ^checksum.Checksum(p[20:], checksum.Checksum(pseudo, 0)))
	}
	return p
}

func TestPacketGuardPreservesMultipleSourcesAndIsolatesReplies(t *testing.T) {
	set, err := model.ParseSourceSet([]string{"10.40.0.2/32", "10.42.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	check := func(src netip.Addr, network, target string) error {
		if revoked.Load() || !set.Allows(src) || target != "8.8.8.8:443" {
			return errors.New("denied")
		}
		return nil
	}
	for _, proto := range []byte{6, 17} {
		guard := NewEgressGuard(check)
		other := NewEgressGuard(check)
		for _, source := range []string{"10.40.0.2", "10.42.0.7"} {
			request := guardTestPacket(proto, source, "8.8.8.8", false)
			before := append([]byte(nil), request...)
			response := guardTestPacket(proto, "8.8.8.8", source, false)
			if guard.Allow(response, false) {
				t.Fatal("unsolicited reply")
			}
			if !guard.Allow(request, true) || !bytes.Equal(request, before) {
				t.Fatal("source rewritten or rejected")
			}
			if !guard.Allow(response, false) || other.Allow(response, false) {
				t.Fatal("reply isolation")
			}
		}
		if guard.Allow(guardTestPacket(proto, "10.40.0.3", "8.8.8.8", false), true) {
			t.Fatal("source spoof")
		}
		damaged := guardTestPacket(proto, "10.40.0.2", "8.8.8.8", false)
		damaged[len(damaged)-1] ^= 1
		if guard.Allow(damaged, true) {
			t.Fatal("checksum bypass")
		}
		revoked.Store(true)
		if guard.Allow(guardTestPacket(proto, "10.40.0.2", "8.8.8.8", false), true) || guard.Allow(guardTestPacket(proto, "8.8.8.8", "10.40.0.2", false), false) {
			t.Fatal("revoked existing flow")
		}
		revoked.Store(false)
		guard.now = func() time.Time { return time.Now().Add(3 * time.Hour) }
		if guard.Allow(guardTestPacket(proto, "8.8.8.8", "10.40.0.2", false), false) {
			t.Fatal("expired reply")
		}
	}
	if NewEgressGuard(nil).Allow(guardTestPacket(17, "10.40.0.2", "8.8.8.8", true), true) {
		t.Fatal("nil policy allowed")
	}
}
func TestPacketGuardRefusesUnsupportedFrames(t *testing.T) {
	for _, mutate := range []func([]byte){func(p []byte) { p[0] = 0x60 }, func(p []byte) { p[0] = 0x46 }, func(p []byte) { p[6] = 0x20 }, func(p []byte) { p[9] = 1 }} {
		p := guardTestPacket(17, "10.40.0.2", "8.8.8.8", true)
		mutate(p)
		if _, _, _, ok := IPv4Flow(p); ok {
			t.Fatal("unsupported packet parsed")
		}
	}
}
