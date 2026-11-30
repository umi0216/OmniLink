package connectivity

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"testing"
)

func TestIPsecSecretIsMutualAndExecutionBound(t *testing.T) {
	a, _ := NewKey()
	b, _ := NewKey()
	x, e := IPsecSecret(a, b.Public(), "execution-a")
	if e != nil {
		t.Fatal(e)
	}
	y, e := IPsecSecret(b, a.Public(), "execution-a")
	if e != nil || x != y || len(x) != 64 {
		t.Fatal("key agreement failed", e)
	}
	z, e := IPsecSecret(a, b.Public(), "execution-b")
	if e != nil || z == x {
		t.Fatal("execution context not bound")
	}
	ss, e := ShadowsocksSecret(a, b.Public(), "execution-a")
	if e != nil {
		t.Fatal(e)
	}
	ssBytes, _ := base64.RawStdEncoding.DecodeString(ss)
	if hex.EncodeToString(ssBytes) == x {
		t.Fatal("cross-protocol secret reused")
	}
	for _, remote := range []string{"", "invalid", string(make([]byte, 64)), "0000000000000000000000000000000000000000000000000000000000000000"} {
		if _, e := IPsecSecret(a, remote, "execution-a"); e == nil {
			t.Fatal("invalid peer accepted")
		}
	}
	if _, e := IPsecSecret(a, b.Public(), ""); e == nil {
		t.Fatal("unbound key accepted")
	}
}
func TestIPsecProbeCrossesKernelRoutingHops(t *testing.T) {
	for _, pair := range [][2]string{{"10.42.1.1", "10.42.2.1"}, {"fd42:1::1", "fd42:2::1"}} {
		s, d := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		p := ipsecProbe(s, d, 1, [16]byte{1})
		a, b, ok := packetAddresses(p)
		if !ok || a != s || b != d || len(p) != 1280 {
			t.Fatal("invalid probe packet")
		}
		hop := 8
		if s.Is6() {
			hop = 7
		}
		if p[hop] != 64 {
			t.Fatal("probe expires inside kernel router")
		}
	}
}
