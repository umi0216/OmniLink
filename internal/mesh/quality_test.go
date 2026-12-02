package mesh

import (
	"net/netip"
	"testing"
	"time"

	"stunturn/internal/transport/pathquality"
)

func TestQualitySelectionHoldHysteresisStalenessAndWithdrawal(t *testing.T) {
	now := time.Now()
	r := New(nil)
	r.now = func() time.Time { return now }
	a := &Link{ID: "a", Peer: "peer", Health: &pathquality.History{}, prefixes: []netip.Prefix{netip.MustParsePrefix("10.40.0.0/24")}}
	b := &Link{ID: "b", Peer: "peer", Health: &pathquality.History{}, prefixes: a.prefixes}
	r.links[a.ID] = a
	r.links[b.ID] = b
	c := pathquality.Config{Enabled: true, HoldSeconds: 10, ImprovementPercent: 20, StaleSeconds: 45}
	var cache routeCache
	var stats routeCacheCounters
	if err := r.SetSelection(c); err != nil {
		t.Fatal(err)
	}
	first := func() string {
		t.Helper()
		routes := r.Routes()
		if len(routes) == 0 {
			t.Fatal("no routes")
		}
		cached := cache.lookup(netip.MustParseAddr("10.40.0.1"), r.routeEpoch, r.routes, now, &stats)
		if len(cached) == 0 || cached[0].link.ID != routes[0].Session {
			t.Fatal("cache retained old quality selection")
		}
		return routes[0].Session
	}
	record := func(ar, br time.Duration) {
		for i := 2; i >= 0; i-- {
			at := now.Add(-time.Duration(i) * time.Second)
			a.Health.Record(ar, true, at)
			b.Health.Record(br, true, at)
		}
	}
	record(200*time.Millisecond, 10*time.Millisecond)
	if err := r.SetSelection(c); err != nil {
		t.Fatal(err)
	}
	if first() != "a" {
		t.Fatal("hold interval bypassed")
	}
	now = now.Add(11 * time.Second)
	r.SetSelection(c)
	if first() != "b" {
		t.Fatal("qualified better path not promoted")
	}
	now = now.Add(time.Second)
	record(time.Millisecond, 200*time.Millisecond)
	r.SetSelection(c)
	if first() != "b" {
		t.Fatal("flapped during hold")
	}
	// Missing fresh probes prevents an old success from justifying a promotion.
	now = now.Add(time.Minute)
	a.Health.Record(time.Millisecond, true, now)
	r.SetSelection(c)
	if first() != "b" {
		t.Fatal("one fresh probe promoted stale history")
	}
	delete(r.links, "b")
	r.rebuild()
	if first() != "a" {
		t.Fatal("withdrawal did not bypass hold")
	}
	// A replacement using the same session ID has a fresh, distinct observer.
	r.links["a"] = &Link{ID: "a", Peer: "peer", Health: &pathquality.History{}, prefixes: a.prefixes}
	a.Health.Record(time.Millisecond, true, now.Add(time.Second))
	r.rebuild()
	if r.Routes()[0].Health.Samples != 0 {
		t.Fatal("retired session observation contaminated replacement")
	}
}

func TestQualitySmallGainDoesNotDisplaceCurrentRoute(t *testing.T) {
	now := time.Now()
	r := New(nil)
	r.now = func() time.Time { return now }
	for _, id := range []string{"a", "b"} {
		h := &pathquality.History{}
		for i := 0; i < 3; i++ {
			rtt := 100 * time.Millisecond
			if id == "b" {
				rtt = 90 * time.Millisecond
			}
			h.Record(rtt, true, now.Add(time.Duration(i-2)*time.Second))
		}
		r.links[id] = &Link{ID: id, Peer: id, Health: h, prefixes: []netip.Prefix{netip.MustParsePrefix("fd42::/64")}}
	}
	c := pathquality.Config{Enabled: true, HoldSeconds: 5}
	r.SetSelection(c)
	now = now.Add(6 * time.Second)
	r.SetSelection(c)
	if r.Routes()[0].Session != "a" {
		t.Fatal("minor fluctuation caused switch")
	}
	if err := r.SetPreferences([]Preference{{Node: "b", Metric: 0}}); err != nil {
		t.Fatal(err)
	}
	if r.Routes()[0].Session != "b" {
		t.Fatal("explicit preference not applied")
	}
}
