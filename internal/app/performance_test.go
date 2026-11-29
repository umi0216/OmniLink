package app

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPerformanceAndSystemRequireSessionAndRejectWrites(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	g := newTestGateway(t)
	h := g.ConsoleHandler()
	cookie, csrf := login(t, g)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	for _, path := range []string{"/api/metrics", "/api/system"} {
		if r := call(h, "GET", path, nil, nil); r.Code != 401 {
			t.Fatal("anonymous telemetry access", r.Code)
		}
		if r := call(h, "POST", path, map[string]any{"enabled": true}, headers); r.Code != 405 {
			t.Fatal("system mutation route unexpectedly available", r.Code)
		}
		if r := call(h, "GET", path, nil, headers); r.Code != 200 || !json.Valid(r.Body.Bytes()) {
			t.Fatal("read failed", r.Code, r.Body.String())
		}
	}
}
func TestPerformanceProbeLatencyExcludesStaleAndFailedChecks(t *testing.T) {
	g := newTestGateway(t)
	now := time.Now()
	g.now = func() time.Time { return now }
	g.probes["fresh"] = Probe{Healthy: true, LatencyMS: 12, CheckedAt: now}
	g.probes["stale"] = Probe{Healthy: true, LatencyMS: 999, CheckedAt: now.Add(-time.Minute)}
	g.probes["failed"] = Probe{LatencyMS: 999, CheckedAt: now}
	g.active["backend"] = 2
	g.requests = 7
	b := g.performanceCounters()
	if b.LatencyMS == nil || *b.LatencyMS != 12 || b.Active != 2 || b.Requests != 7 {
		t.Fatal("misleading performance summary", b)
	}
}
