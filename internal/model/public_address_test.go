package model

import (
	"math/rand/v2"
	"net/netip"
	"testing"
)

func TestPublicAddressCompilerConsistency(t *testing.T) {
	rng := rand.New(rand.NewPCG(13, 19))
	for i := 0; i < 10000; i++ {
		var b [16]byte
		for j := range b {
			b[j] = byte(rng.Uint32())
		}
		ip := netip.AddrFrom16(b)
		if i%2 == 0 {
			ip = netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
		}
		if PublicAddress(ip) != PublicPrefix(netip.PrefixFrom(ip, ip.BitLen())) {
			t.Fatal("packet/prefix policy differs", ip)
		}
	}
	for _, text := range []string{"0.0.0.0/0", "::/0", "8.0.0.0/6", "2000::/3", "224.0.0.0/3", "::ffff:8.8.8.8/128"} {
		if PublicPrefix(netip.MustParsePrefix(text)) {
			t.Fatal("mixed/special prefix allowed", text)
		}
	}
	for _, p := range PublicAddressExclusions() {
		if PublicAddress(p.Addr()) || PublicPrefix(p) {
			t.Fatal("exclusion allowed", p)
		}
	}
	copy := PublicAddressExclusions()
	copy[0] = netip.MustParsePrefix("8.8.8.8/32")
	if !PublicAddress(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("mutable global policy")
	}
}
