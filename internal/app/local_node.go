package app

import (
	"net/http"

	"stunturn/internal/httpx"
)

// localNodeView identifies the actual local runtime, never an IP/name heuristic.
func (g *Gateway) localNodeView() map[string]any {
	if g.local == nil {
		return map[string]any{"available": false}
	}
	s := g.local.snapshot()
	return map[string]any{"available": true, "id": s.NodeID, "name": s.Name, "joined": s.NodeID != "", "capabilities": g.local.capabilities()}
}

// Only the console's own runtime is configurable through these authenticated routes.
func (g *Gateway) localNodeAPI(w http.ResponseWriter, r *http.Request) {
	if g.local == nil {
		httpx.Reply(w, http.StatusConflict, map[string]string{"error": "请先启用统一节点"})
		return
	}
	switch r.PathValue("action") {
	case "services":
		if r.Method == "GET" || r.Method == "POST" || r.Method == "DELETE" && r.PathValue("id") != "" {
			g.local.localServices(w, r)
			return
		}
	case "ingresses":
		if r.Method == "GET" || r.Method == "POST" || (r.Method == "PUT" || r.Method == "DELETE") && r.PathValue("id") != "" {
			g.local.ingressAPI(w, r)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	httpx.Reply(w, http.StatusMethodNotAllowed, map[string]string{"error": "不支持的操作"})
}
