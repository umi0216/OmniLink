package mesh

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"stunturn/internal/transport/packet"
)

func TestDynamicRoutesLongestPrefixMetricWithdrawalAndRevocation(t *testing.T) {
	for _, cache := range []bool{false, true} {
		name := "scan"
		if cache {
			name = "cache"
		}
		t.Run(name, func(t *testing.T) { testDynamicRoutes(t, cache) })
	}
}
func testDynamicRoutes(t *testing.T, cache bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host, dev := net.Pipe()
	r := New(packet.NewStream(dev))
	r.SetRouteCache(cache)
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() { r.Close(); host.Close(); <-done }()
	attach := func(id, peer, prefix string, revoked *atomic.Bool) (net.Conn, func()) {
		a, b := net.Pipe()
		finished := make(chan error, 1)
		guard := packet.NewNativeGuard(func(f packet.NativeFlow) error {
			if revoked.Load() || f.Source.String() != "10.42.0.1" {
				return errors.New("denied")
			}
			return nil
		})
		go func() {
			finished <- r.Attach(ctx, Link{ID: id, Peer: peer, Profile: "test", Prefixes: []string{prefix}, Endpoint: packet.NewStream(a), Guard: guard})
		}()
		deadline := time.Now().Add(time.Second)
		for !r.HasLink(id) {
			if time.Now().After(deadline) {
				t.Fatal("attach timeout", id)
			}
			time.Sleep(time.Millisecond)
		}
		closed := false
		closeLink := func() {
			if !closed {
				closed = true
				b.Close()
				<-finished
			}
		}
		t.Cleanup(closeLink)
		return b, closeLink
	}
	var broadDenied, narrowDenied, backupDenied atomic.Bool
	broad, _ := attach("a-broad", "broad", "10.44.0.0/16", &broadDenied)
	narrow, closeNarrow := attach("z-specific", "primary", "10.44.1.0/24", &narrowDenied)
	backup, closeBackup := attach("b-backup", "backup", "10.44.1.0/24", &backupDenied)
	if err := r.SetPreferences([]Preference{{Node: "primary", Metric: 10}, {Node: "backup", Metric: 50}, {Node: "broad", Metric: 0}}); err != nil {
		t.Fatal(err)
	}
	send := func(dst string, to net.Conn, port uint16) {
		t.Helper()
		host.SetWriteDeadline(time.Now().Add(time.Second))
		if err := packet.Write(host, testUDP("10.42.0.1", dst, port, 8080)); err != nil {
			t.Fatal(err)
		}
		to.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := packet.Read(to); err != nil {
			t.Fatal("wrong next hop", dst, err)
		}
	}
	send("10.44.1.7", narrow, 40001)
	send("10.44.2.7", broad, 40002)
	if err := r.SetPreferences([]Preference{{Node: "primary", Metric: 10}, {Node: "backup", Profile: "test", Metric: 1}}); err != nil {
		t.Fatal(err)
	}
	send("10.44.1.7", backup, 40003)
	send("10.44.1.7", backup, 40003)
	backupDenied.Store(true)
	send("10.44.1.7", narrow, 40004) // Preferred route never overrides live authorization.
	backupDenied.Store(false)
	send("10.44.1.7", backup, 40003) // A cached fallback cannot hide a restored preferred candidate.
	if cache && r.Metrics().RouteCache.Hits < 3 {
		t.Fatal("cache was not exercised")
	}
	closeBackup()
	closeNarrow()
	send("10.44.1.7", broad, 40005) // Withdrawn sessions no longer participate.
	if got := r.Routes(); len(got) != 1 || got[0].Peer != "broad" || got[0].Prefix != "10.44.0.0/16" {
		t.Fatal(got)
	}
	// A route can never mint a return association on a different session.
	broad.SetWriteDeadline(time.Now().Add(time.Second))
	if err := packet.Write(broad, testUDP("10.44.1.7", "10.42.0.1", 8080, 40001)); err != nil {
		t.Fatal(err)
	}
	host.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := packet.Read(host); err == nil {
		t.Fatal("foreign session reply passed")
	}
	if err := packet.Write(broad, testUDP("10.44.1.7", "10.42.0.1", 8080, 40005)); err != nil {
		t.Fatal(err)
	}
	host.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := packet.Read(host); err != nil {
		t.Fatal("bound reply denied", err)
	}
}

func TestRoutePreferencesRejectDuplicatesAndInvalidLimits(t *testing.T) {
	for _, prefs := range [][]Preference{{{Node: ""}}, {{Node: "n", Metric: -1}}, {{Node: "n", Metric: 65536}}, {{Node: "n"}, {Node: "n"}}, make([]Preference, 129)} {
		if ValidatePreferences(prefs) == nil {
			t.Fatal("invalid preference accepted", prefs)
		}
	}
	prefs := []Preference{{Node: "n", Metric: 50}, {Node: "n", Profile: "quic", Metric: 20}}
	if err := ValidatePreferences(prefs); err != nil {
		t.Fatal(err)
	}
	if metricFor(&Link{Peer: "n", Profile: "quic"}, prefs) != 20 || metricFor(&Link{Peer: "n", Profile: "wg"}, prefs) != 50 || metricFor(&Link{Peer: "other"}, prefs) != 100 {
		t.Fatal("profile specificity")
	}
}

func TestRouterRequiresExplicitCanonicalUnicastScope(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	r := New(packet.NewStream(a))
	defer r.Close()
	guard := packet.NewNativeGuard(func(packet.NativeFlow) error { return nil })
	for _, prefixes := range [][]string{nil, {"0.0.0.0/0"}, {"10.44.1.1/24"}, {"10.44.0.0/16", "10.44.1.0/24"}} {
		if err := r.Attach(context.Background(), Link{ID: "invalid", Prefixes: prefixes, Endpoint: packet.NewStream(b), Guard: guard}); err == nil {
			t.Fatal("invalid route accepted")
		}
	}
}
