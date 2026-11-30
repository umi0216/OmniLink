package app

import (
	"context"
	"net/http"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/platform/system"
	"stunturn/internal/telemetry"
)

func (g *Gateway) performanceCounters() telemetry.Business {
	b := telemetry.Business{}
	for _, n := range g.nodes() {
		if n.Online {
			b.Online++
		}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	b.Requests = g.requests
	for _, count := range g.active {
		b.Active += count
	}
	var count int
	var latency float64
	for _, p := range g.probes {
		if p.Healthy && g.now().Sub(p.CheckedAt) < 30*time.Second {
			count++
			latency += float64(p.LatencyMS)
		}
	}
	if count > 0 {
		latency /= float64(count)
		b.LatencyMS = &latency
	}
	return b
}
func (g *Gateway) performance(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	httpx.Reply(w, 200, map[string]any{"samples": g.metrics.History(), "interval_seconds": 5, "retention_seconds": 3600, "scope": "local", "persistent": false})
}
func (g *Gateway) systemStatus(w http.ResponseWriter, r *http.Request) { systemStatus(w, r) }
func systemStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	w.Header().Set("Cache-Control", "no-store")
	httpx.Reply(w, 200, system.Read(ctx))
}
