package app

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestNetworkManagementRequiresAdminAndCSRF(t *testing.T) {
	m := managerFixture(t)
	var hits atomic.Int32
	dir, e := os.MkdirTemp("", "omnilink-network-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"available":true,"transactions":[]}`))
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	m.config.NetworkSocket = socket
	handler := m.Handler()
	if r := call(handler, "GET", "/api/network", nil, nil); r.Code != 401 {
		t.Fatal(r.Code)
	}
	if r := call(handler, "POST", "/api/network/apply", map[string]any{}, nil); r.Code != 401 {
		t.Fatal(r.Code)
	}
	headers := clientLogin(t, m)
	noCSRF := map[string]string{"Cookie": headers["Cookie"]}
	if r := call(handler, "POST", "/api/network/apply", map[string]any{}, noCSRF); r.Code != 403 {
		t.Fatal(r.Code)
	}
	if hits.Load() != 0 {
		t.Fatal("unauthenticated request reached privileged helper")
	}
	if r := call(handler, "GET", "/api/network", nil, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r := call(handler, "POST", "/api/network/plan", map[string]any{}, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if hits.Load() != 2 {
		t.Fatal("authorized local request not forwarded")
	}
	if r := call(handler, "POST", "/api/network/execute", map[string]any{}, headers); r.Code == 200 {
		t.Fatal("arbitrary helper action accepted")
	}
	if hits.Load() != 2 {
		t.Fatal("unknown operation reached helper")
	}
	// Console route refers to the local node, without a leader/authority dependency.
	g, _ := enrollmentFixture(t)
	g.local = m
	c, csrf := login(t, g)
	if r := call(g.ConsoleHandler(), "GET", "/api/system/network", nil, map[string]string{"Cookie": c, "X-CSRF-Token": csrf}); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
}
func TestNetworkManagementDisabledByDefault(t *testing.T) {
	m := managerFixture(t)
	headers := clientLogin(t, m)
	if r := call(m.Handler(), "GET", "/api/network", nil, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r := call(m.Handler(), "POST", "/api/network/apply", map[string]any{}, headers); r.Code != 409 {
		t.Fatal(r.Body.String())
	}
}
