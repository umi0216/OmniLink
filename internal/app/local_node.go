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
	action := r.PathValue("action")
	if !g.local.roles.Has("agent") && (action == "private-access" || action == "services" || action == "bindings" || action == "publish-service" || action == "import-binding" || action == "binding-options" || action == "binding-plan") {
		http.NotFound(w, r)
		return
	}
	switch r.PathValue("action") {
	case "tls":
		g.local.certificatesAPI(w, r)
		return
	case "panel":
		g.local.panelAPI(w, r)
		return
	case "topology":
		if r.Method == "GET" {
			g.local.topologyAPI(w, r)
			return
		}
	case "frames":
		if r.Method == "GET" || r.Method == "POST" {
			r.SetPathValue("operation", r.PathValue("id"))
			g.local.framesAPI(w, r)
			return
		}
	case "mesh":
		if r.Method == "GET" || r.Method == "POST" {
			r.SetPathValue("operation", r.PathValue("id"))
			g.local.meshAPI(w, r)
			return
		}
	case "mesh-domains":
		g.local.meshDomainsAPI(w, r)
		return
	case "publish-service":
		if r.Method == "POST" && r.PathValue("id") != "" {
			g.local.publishLocalService(w, r)
			return
		}
	case "import-binding":
		if r.Method == "POST" {
			g.local.importResourceBinding(w, r)
			return
		}
	case "binding-options":
		if r.Method == "GET" {
			g.local.bindingOptions(w, r)
			return
		}
	case "binding-plan":
		if r.Method == "POST" {
			g.local.planBinding(w, r)
			return
		}
	case "bindings":
		if r.Method == "GET" || r.Method == "POST" || (r.Method == "PUT" || r.Method == "DELETE") && r.PathValue("id") != "" {
			g.local.bindingAPI(w, r)
			return
		}
	case "private-access":
		if r.Method == "GET" || r.Method == "POST" {
			g.local.privateAccessAPI(w, r)
			return
		}
	case "services":
		if r.Method == "PUT" && r.PathValue("id") != "" {
			g.local.updatePrivateService(w, r)
			return
		}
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
