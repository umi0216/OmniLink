package egress

import (
	"net/netip"
	"testing"
)

func TestPublicPrefixRejectsMixedRanges(t *testing.T) {
	for _, text := range []string{"8.8.8.0/24", "1.1.1.1/32", "2606:4700::/32"} {
		if !PublicPrefix(netip.MustParsePrefix(text)) {
			t.Fatal(text)
		}
	}
	for _, text := range []string{"0.0.0.0/0", "8.0.0.0/6", "172.0.0.0/8", "192.0.0.0/8", "2000::/3", "2001:db8::/32", "::ffff:8.8.8.8/128", "10.0.0.0/8", "224.0.0.0/4"} {
		if PublicPrefix(netip.MustParsePrefix(text)) {
			t.Fatal(text)
		}
	}
}
