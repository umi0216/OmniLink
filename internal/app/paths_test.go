package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestWireGuardICEBusinessAndHTTPSFallback(t *testing.T) {
	g, ts := enrollmentFixture(t)
	g.config.Connectivity = ConnectivityConfig{Enabled: true}
	m := managerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": ts.URL, "name": "路径验收节点", "code": mintInvite(t, g)}, clientLogin(t, m)); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	id := m.snapshot().NodeID
	done := make(chan struct{})
	go func() { m.maintain(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("maintainer leaked")
		}
	})
	until := time.Now().Add(20 * time.Second)
	for time.Now().Before(until) {
		g.mu.RLock()
		ready := g.paths[id] != nil
		g.mu.RUnlock()
		if ready {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	g.mu.RLock()
	path := g.paths[id]
	g.mu.RUnlock()
	if path == nil {
		t.Fatal("WireGuard path did not become ready", g.nodes())
	}
	if p := path.observe(); p.Security != "WireGuard" || p.Kind != "direct" {
		t.Fatal("not a verified WireGuard direct path", p)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			kind, data, err := c.Read(r.Context())
			if err == nil {
				_ = c.Write(r.Context(), kind, data)
			}
			return
		}
		if r.URL.Path == "/healthz" {
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Log("backend upload", err)
			return
		}
		_, _ = w.Write(data)
	}))
	defer backend.Close()
	rule := ProxyRule{ID: "wg-test", Name: "WG business", Domains: []string{"wg.example.com"}, Algorithm: "round_robin", Enabled: true, HealthPath: "/healthz", Backends: []Backend{{NodeID: id, Target: backend.URL, Weight: 1}}}
	if err := g.store.update(func(d *DiskState) error { d.Rules = append(d.Rules, rule); return nil }); err != nil {
		t.Fatal(err)
	}
	g.checkBackends(ctx)
	payload := make([]byte, 512<<10)
	_, _ = rand.Read(payload)
	forward := func() {
		req := httptest.NewRequest("POST", "http://wg.example.com/echo", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		g.PublicHandler().ServeHTTP(rec, req)
		if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), payload) {
			t.Fatal("real proxy payload failed", rec.Code, rec.Body.Len())
		}
	}
	before := path.observe()
	t.Log("checking WireGuard upload/download")
	forward()
	after := path.observe()
	if after.BytesSent-before.BytesSent < uint64(len(payload)) || after.BytesReceived-before.BytesReceived < uint64(len(payload)) {
		t.Fatal("business bypassed encrypted path", before, after)
	}
	pub := httptest.NewServer(g.PublicHandler())
	defer pub.Close()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(pub.URL, "http")+"/ws", &websocket.DialOptions{Host: "wg.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err = ws.Write(ctx, websocket.MessageBinary, payload[:16384]); err != nil {
		t.Fatal(err)
	}
	_, data, err := ws.Read(ctx)
	if err != nil || !bytes.Equal(data, payload[:16384]) {
		t.Fatal("WG WebSocket failed", err)
	}
	_ = ws.CloseNow()
	// A dead accelerated path must leave the already established HTTPS base
	// available for new business requests, without replaying active requests.
	path.cancel()
	waitFor(t, func() bool { g.mu.RLock(); defer g.mu.RUnlock(); return g.paths[id] == nil })
	t.Log("checking HTTPS fallback")
	forward()
	if err = g.store.update(func(d *DiskState) error { d.Nodes[0].PathMode = "turn-tls"; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err = g.dialNodeStream(ctx, id); err == nil {
		t.Fatal("forced path silently used HTTPS fallback")
	}
	if rec := call(g.ConsoleHandler(), "GET", "/node-api/path", nil, nil); rec.Code != 401 {
		t.Fatal("anonymous path accepted")
	}
	admin, csrf := login(t, g)
	if rec := call(g.ConsoleHandler(), "PUT", "/api/nodes/"+id+"/path", map[string]string{"mode": "https"}, map[string]string{"Cookie": admin}); rec.Code != 403 {
		t.Fatal("path mutation missing CSRF")
	}
	if rec := call(g.ConsoleHandler(), "PUT", "/api/nodes/"+id+"/path", map[string]string{"mode": "bogus"}, map[string]string{"Cookie": admin, "X-CSRF-Token": csrf}); rec.Code != 400 {
		t.Fatal("unknown path allowed")
	}
}
