package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"stunturn/internal/httpx"
)

func (m *ClientManager) managedHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /managed/certificate-transfer", m.certificateTransfer)
	mux.HandleFunc("GET /managed/tls", m.certificatesAPI)
	for _, method := range []string{"GET", "POST"} {
		mux.HandleFunc(method+" /managed/ingresses", m.ingressAPI)
	}
	for _, method := range []string{"PUT", "DELETE"} {
		mux.HandleFunc(method+" /managed/ingresses/{id}", m.ingressAPI)
	}
	mux.HandleFunc("GET /managed/services", func(w http.ResponseWriter, r *http.Request) { httpx.Reply(w, 200, m.peerReport()) })
	return mux
}
func (g *Gateway) managedNode(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "ingresses" && action != "services" && !(action == "tls" && r.Method == "GET") {
		http.NotFound(w, r)
		return
	}
	id := r.PathValue("node")
	p, ok := g.nodePolicies()[id]
	if !ok {
		httpx.Error(w, 404, errors.New("节点不存在"))
		return
	}
	u, err := nodeURL(p)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	u.Path = "/managed/" + action
	if r.PathValue("item") != "" {
		u.Path += "/" + r.PathValue("item")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), r.Body)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	req.Header.Set(tunnelTokenHeader, p.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Transport: g.nodeTransport(id, p)}).Do(req)
	if err != nil {
		httpx.Error(w, 502, errors.New("节点管理通道不可用"))
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	if r.Method != "GET" {
		g.operationAudit("node.configure", id+" "+action)
	}
}

// Both HTTPS and WireGuard paths expose the same authenticated node services.
func (m *ClientManager) localAgent(state clientIdentity) *Agent {
	return &Agent{targetAllowed: m.publicTargetAllowed, managed: m.managedHandler(), operations: m.operations, config: AgentConfig{NodeID: state.NodeID, Token: state.Token}, client: &http.Client{Transport: httpx.Transport()}}
}
