package app

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"stunturn/internal/httpx"
	"stunturn/internal/platform/network"
)

func (g *Gateway) serverFirewallAPI(w http.ResponseWriter, r *http.Request) {
	if g.local == nil {
		if r.Method != "GET" {
			httpx.Error(w, 409, errors.New("请先启用本机节点"))
			return
		}
		httpx.Reply(w, 200, map[string]any{"available": false, "error": "请先启用本机节点"})
		return
	}
	g.local.serverFirewallAPI(w, r)
}
func (m *ClientManager) serverFirewallAPI(w http.ResponseWriter, r *http.Request) {
	if m.config.NetworkSocket == "" {
		if r.Method != "GET" {
			httpx.Error(w, 409, errors.New("未启用网络助手"))
			return
		}
		httpx.Reply(w, 200, map[string]any{"available": false, "error": "未启用网络助手"})
		return
	}
	if r.Method == "POST" && !slices.Contains([]string{"plan", "apply", "confirm", "rollback", "restore"}, r.PathValue("operation")) {
		http.NotFound(w, r)
		return
	}
	action := "server-firewall"
	if op := r.PathValue("operation"); op != "" {
		action += "/" + op
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	code, data, err := network.Forward(r.Context(), m.config.NetworkSocket, r.Method, action, r.Body)
	if err != nil {
		httpx.Error(w, 503, errors.New("本机防火墙助手不可达；请恢复助手以确保未确认配置撤回"))
		return
	}
	if code == http.StatusNotFound {
		httpx.Error(w, 409, errors.New("请更新网络助手以配置本机防火墙"))
		return
	}
	if r.Method == "POST" && code == 200 {
		slog.Info("host firewall action", "action", r.PathValue("operation"))
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(data)
}
