package app

import (
	"encoding/json"
	"testing"

	"stunturn/internal/cluster"
)

func TestConsoleLocalServiceAuthorizationAndIdentity(t *testing.T) {
	g := newTestGateway(t)
	m := managerFixture(t)
	m.identity.NodeID = "self-node"
	m.identity.Name = "This node"
	g.local = m
	cookie, csrf := login(t, g)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	h := g.ConsoleHandler()
	body := map[string]any{"name": "Web", "kind": "tcp", "target": "127.0.0.1:8080", "enabled": true}
	if r := call(h, "GET", "/api/local/services", nil, nil); r.Code != 401 {
		t.Fatal("anonymous local access", r.Code)
	}
	if r := call(h, "POST", "/api/local/services", body, map[string]string{"Cookie": cookie}); r.Code != 403 {
		t.Fatal("missing CSRF accepted", r.Code)
	}
	// Local declarations remain local even on a follower or without quorum.
	g.cluster = &cluster.Node{}
	if r := call(g.ConsoleHandler(), "POST", "/api/local/services", body, headers); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	g.cluster = nil
	var report peerReport
	r := call(h, "GET", "/api/local/services", nil, headers)
	if err := json.Unmarshal(r.Body.Bytes(), &report); err != nil || len(report.Services) != 1 {
		t.Fatal("service not persisted", r.Body.String())
	}
	if report.Services[0].Target != "127.0.0.1:8080" || len(g.store.snapshot().PeerRules) != 0 {
		t.Fatal("declaration changed unrelated cluster configuration")
	}
	entry := NodeIngress{Name: "Local", Listen: "127.0.0.1:18088", Path: "/", Backends: []IngressBackend{{LocalService: report.Services[0].ID, Scheme: "http", Weight: 1}}}
	if r := call(h, "POST", "/api/local/ingresses", entry, headers); r.Code != 200 {
		t.Fatal("local ingress failed", r.Body.String())
	}
	if r := call(h, "GET", "/api/local/ingresses", nil, headers); r.Code != 200 {
		t.Fatal("local ingress read failed", r.Body.String())
	}
	var state struct {
		Local struct {
			ID string `json:"id"`
		} `json:"local_node"`
	}
	r = call(h, "GET", "/api/state", nil, headers)
	if err := json.Unmarshal(r.Body.Bytes(), &state); err != nil || state.Local.ID != "self-node" {
		t.Fatal("local identity missing", r.Body.String())
	}
	if r := call(h, "PUT", "/api/local/services", body, headers); r.Code != 405 {
		t.Fatal("unsupported method accepted", r.Code)
	}
	if r := call(h, "DELETE", "/api/local/services/"+report.Services[0].ID, nil, headers); r.Code != 200 {
		t.Fatal("service revocation failed", r.Body.String())
	}
	if len(m.peerReport().Services) != 0 {
		t.Fatal("service not revoked")
	}
}

func TestLegacyConsoleLocalFeaturesUnavailable(t *testing.T) {
	g := newTestGateway(t)
	cookie, _ := login(t, g)
	r := call(g.ConsoleHandler(), "GET", "/api/local/services", nil, map[string]string{"Cookie": cookie})
	if r.Code != 409 {
		t.Fatal("legacy console silently guessed a local node", r.Code)
	}
}
