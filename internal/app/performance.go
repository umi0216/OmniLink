package app

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/platform/network"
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
func (g *Gateway) systemStatus(w http.ResponseWriter, r *http.Request) {
	socket := ""
	if g.local != nil {
		socket = g.local.config.NetworkSocket
	}
	systemStatus(w, r, socket)
}
func (m *ClientManager) systemStatus(w http.ResponseWriter, r *http.Request) {
	systemStatus(w, r, m.config.NetworkSocket)
}
func firewallSnapshot(ctx context.Context, socket string) system.Result {
	if socket == "" {
		result := system.ReadFirewall(ctx)
		if result.Error == "需要系统读取权限" {
			result.Error = "未启用网络助手，无法读取防火墙"
		}
		return result
	}
	code, data, err := network.Forward(ctx, socket, "GET", "firewall", nil)
	if err != nil {
		return system.Result{Error: "网络助手不可用，无法读取防火墙"}
	}
	if code == http.StatusNotFound {
		return system.Result{Error: "请更新网络助手以读取防火墙"}
	}
	var result system.Result
	if code != http.StatusOK || json.Unmarshal(data, &result) != nil {
		return system.Result{Error: "网络助手防火墙响应无效"}
	}
	if !result.Available {
		if result.Error == "" {
			result.Error = "网络助手未能读取防火墙"
		}
		result.Data = nil
		return result
	}
	var rules struct {
		NFTables []json.RawMessage `json:"nftables"`
	}
	if result.Error != "" || json.Unmarshal(result.Data, &rules) != nil || rules.NFTables == nil {
		return system.Result{Error: "网络助手防火墙响应无效"}
	}
	return result
}
func systemStatus(w http.ResponseWriter, r *http.Request, socket string) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	w.Header().Set("Cache-Control", "no-store")
	httpx.Reply(w, 200, system.ReadWithFirewall(ctx, func(ctx context.Context) system.Result { return firewallSnapshot(ctx, socket) }))
}
