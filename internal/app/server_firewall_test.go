package app

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestServerFirewallAdminAndCSRF(t *testing.T) {
	dir, e := os.MkdirTemp("", "ol-server-fw-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "control.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	var hits atomic.Int32
	helper := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/server-firewall" && r.URL.Path != "/server-firewall/plan" {
			t.Error("unexpected privileged path", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"available":true}`))
	})}
	go helper.Serve(listener)
	defer helper.Close()
	m := managerFixture(t)
	m.config.NetworkSocket = socket
	g, _ := enrollmentFixture(t)
	g.local = m
	c, csrf := login(t, g)
	for _, v := range []struct {
		h       http.Handler
		headers map[string]string
	}{{m.Handler(), clientLogin(t, m)}, {g.ConsoleHandler(), map[string]string{"Cookie": c, "X-CSRF-Token": csrf}}} {
		before := hits.Load()
		for _, path := range []string{"/api/server-firewall", "/api/server-firewall/plan", "/api/server-firewall/apply"} {
			method := "POST"
			if path == "/api/server-firewall" {
				method = "GET"
			}
			if r := call(v.h, method, path, map[string]any{}, nil); r.Code != 401 {
				t.Fatal(path, r.Code)
			}
		}
		if r := call(v.h, "POST", "/api/server-firewall/plan", map[string]any{}, map[string]string{"Cookie": v.headers["Cookie"]}); r.Code != 403 {
			t.Fatal("CSRF bypass", r.Code)
		}
		if hits.Load() != before {
			t.Fatal("unauthorized request reached privileged helper")
		}
		if r := call(v.h, "GET", "/api/server-firewall", nil, v.headers); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		if r := call(v.h, "POST", "/api/server-firewall/plan", map[string]any{}, v.headers); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		if r := call(v.h, "POST", "/api/server-firewall/execute", map[string]any{}, v.headers); r.Code != 404 {
			t.Fatal("arbitrary action admitted", r.Code)
		}
		if hits.Load() != before+2 {
			t.Fatal("unexpected helper calls")
		}
	}
	m.config.NetworkSocket = ""
	if r := call(m.Handler(), "POST", "/api/server-firewall/plan", map[string]any{}, clientLogin(t, m)); r.Code != 409 {
		t.Fatal("missing helper presented as success", r.Code)
	}
}
