package app

import (
	"errors"
	"net/http"

	"stunturn/internal/httpx"
	"stunturn/internal/platform/network"
)

func (m *ClientManager) networkAPI(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("operation")
	if action == "" {
		action = "status"
	}
	if m.config.NetworkSocket == "" {
		if r.Method == "GET" && action == "status" {
			httpx.Reply(w, 200, map[string]any{"available": false, "reason": "未启用网络助手", "transactions": []any{}})
			return
		}
		httpx.Error(w, 409, errors.New("未启用网络助手"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	code, data, err := network.Forward(r.Context(), m.config.NetworkSocket, r.Method, action, r.Body)
	if err != nil {
		httpx.Error(w, 503, errors.New("网络助手不可达；已有配置不会因此回退本机出口"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(data)
}
func (g *Gateway) networkAPI(w http.ResponseWriter, r *http.Request) {
	if g.local == nil {
		httpx.Reply(w, 409, map[string]string{"error": "请先启用统一节点"})
		return
	}
	g.local.networkAPI(w, r)
}
