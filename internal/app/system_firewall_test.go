package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"stunturn/internal/platform/system"
)

func TestSystemFirewallUsesLocalHelperAndAdminSession(t *testing.T) {
	dir, err := os.MkdirTemp("", "ol-fw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != "GET" || r.URL.Path != "/firewall" || r.URL.RawQuery != "" || r.ContentLength != 0 {
			t.Error("unexpected privileged request", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"available":true,"data":{"nftables":[{"table":{"family":"inet","name":"external-test"}}]}}`))
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	// No local nft executable exists: success must come from the Unix helper.
	t.Setenv("PATH", t.TempDir())
	m := managerFixture(t)
	m.config.NetworkSocket = socket
	g, _ := enrollmentFixture(t)
	g.local = m
	for _, handler := range []http.Handler{m.Handler(), g.ConsoleHandler()} {
		if r := call(handler, "GET", "/api/system", nil, nil); r.Code != 401 {
			t.Fatal(r.Code)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("unauthenticated request reached helper")
	}
	cookie, csrf := login(t, g)
	for _, v := range []struct {
		handler http.Handler
		headers map[string]string
	}{
		{m.Handler(), clientLogin(t, m)},
		{g.ConsoleHandler(), map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}},
	} {
		r := call(v.handler, "GET", "/api/system?command=flush", nil, v.headers)
		var snapshot system.Snapshot
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &snapshot) != nil || !snapshot.Firewall.Available || !snapshot.ReadOnly {
			t.Fatal(r.Code, r.Body.String())
		}
		if string(snapshot.Firewall.Data) != `{"nftables":[{"table":{"family":"inet","name":"external-test"}}]}` {
			t.Fatal(snapshot.Firewall)
		}
		if r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("snapshot cached")
		}
	}
	if hits.Load() != 2 {
		t.Fatal("wrong helper routing", hits.Load())
	}
}

func TestSystemFirewallHelperFailuresAreNotEmptyRules(t *testing.T) {
	dir, err := os.MkdirTemp("", "ol-fw-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	type response struct {
		code int
		body string
	}
	var next atomic.Pointer[response]
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := next.Load()
		w.WriteHeader(v.code)
		w.Write([]byte(v.body))
	})}
	go server.Serve(listener)
	defer server.Close()
	for _, v := range []response{
		{404, `{}`}, {500, `{"error":"failed"}`}, {200, `broken`}, {200, `{}`},
		{200, `{"available":true,"data":{}}`}, {200, `{"available":true,"data":{"nftables":null}}`},
		{200, `{"available":false,"data":{"nftables":[]},"error":"读取超时"}`},
	} {
		next.Store(&v)
		result := firewallSnapshot(context.Background(), socket)
		if result.Available || result.Error == "" || len(result.Data) != 0 {
			t.Fatal("failure presented as valid empty rules", v, result)
		}
	}
	next.Store(&response{200, `{"available":true,"data":{"nftables":[]}}`})
	if result := firewallSnapshot(context.Background(), socket); !result.Available {
		t.Fatal("valid empty rules rejected", result)
	}
	server.Close()
	if result := firewallSnapshot(context.Background(), socket); result.Available || result.Error == "" {
		t.Fatal("offline helper hidden", result)
	}
}
