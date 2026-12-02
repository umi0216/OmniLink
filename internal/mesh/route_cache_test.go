package mesh

import (
	"fmt"
	"net/netip"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func TestRouteCacheBoundsEpochExpiryAndCandidateOrder(t *testing.T) {
	var c routeCache
	var stats routeCacheCounters
	now := time.Now()
	routes := []routeCandidate{{prefix: netip.MustParsePrefix("10.0.0.0/8"), link: &Link{ID: "return", Provider: true}}, {prefix: netip.MustParsePrefix("10.1.0.0/16"), link: &Link{ID: "outbound"}}}
	dst := netip.MustParseAddr("10.1.1.1")
	check := func(got []routeCandidate) {
		t.Helper()
		if len(got) != 2 || got[0].link.ID != "return" || got[1].link.ID != "outbound" {
			t.Fatal("candidate order changed", got)
		}
	}
	check(c.lookup(dst, 1, routes, now, &stats))
	check(c.lookup(dst, 1, routes, now, &stats))
	if stats.hits.Load() != 1 {
		t.Fatal("not cached")
	}
	check(c.lookup(dst, 1, routes, now.Add(31*time.Second), &stats))
	if stats.misses.Load() != 2 {
		t.Fatal("expired entry reused")
	}
	if len(c.lookup(dst, 2, nil, now, &stats)) != 0 {
		t.Fatal("withdrawn route cached")
	}
	for i := 0; i < routeCacheDestinations*3; i++ {
		c.lookup(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 2, routes, now, &stats)
		if len(c.entries) > routeCacheDestinations || c.candidates > routeCacheCandidates {
			t.Fatal("unbounded destinations")
		}
	}
	large := make([]routeCandidate, 4096)
	for i := range large {
		large[i] = routes[0]
	}
	for i := 0; i < 32; i++ {
		c.lookup(netip.AddrFrom4([4]byte{10, 2, 0, byte(i)}), 3, large, now, &stats)
		if c.candidates > routeCacheCandidates {
			t.Fatal("unbounded candidate storage")
		}
	}
}

func BenchmarkAuthorizedRouteLookup(b *testing.B) {
	for _, count := range []int{16, 256} {
		for _, cached := range []bool{false, true} {
			b.Run(fmt.Sprintf("routes=%d/cache=%t", count, cached), func(b *testing.B) {
				var c routeCache
				var stats routeCacheCounters
				routes := make([]routeCandidate, count)
				for i := range routes {
					routes[i] = routeCandidate{prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 44, byte(i), 0}), 24), link: &Link{Guard: packet.NewNativeGuard(func(packet.NativeFlow) error { return nil })}}
				}
				dst := netip.AddrFrom4([4]byte{10, 44, byte(count - 1), 7})
				p := testUDP("10.42.0.1", dst.String(), 40000, 8080)
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					candidates := routes
					if cached {
						candidates = c.lookup(dst, 1, routes, time.Now(), &stats)
					}
					matched := false
					for _, r := range candidates {
						if r.prefix.Contains(dst) && r.link.Guard.Check(p, true) {
							matched = true
							break
						}
					}
					if !matched {
						b.Fatal("no authorized route")
					}
				}
			})
		}
	}
}
