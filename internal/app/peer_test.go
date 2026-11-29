package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPeerServiceValidation(t *testing.T) {
	for _, target := range []string{"example.com:22", "0.0.0.0:22", "169.254.169.254:80", "8.8.8.8:53", "127.0.0.1:0"} {
		if validateTCPService(TCPService{Name: "test", Target: target}) == nil {
			t.Fatal("invalid target admitted", target)
		}
	}
	nodes := []EnrolledNode{{ID: "a"}, {ID: "b"}}
	p := PeerRule{Name: "test", Provider: "a", Consumer: "b", Service: "s", Listen: "127.0.0.1:12000", Mode: "auto"}
	if err := validatePeerRule(p, nodes); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"0.0.0.0:12000", "192.168.1.1:12000", "127.0.0.1:22"} {
		p.Listen = addr
		if validatePeerRule(p, nodes) == nil {
			t.Fatal("unsafe listener admitted")
		}
	}
}
func TestPeerTCPPathsAndRevocation(t *testing.T) {
	for _, mode := range []string{"https", "direct", "auto"} {
		t.Run(mode, func(t *testing.T) {
			g, server := enrollmentFixture(t)
			g.config.Connectivity.Enabled = mode == "direct"
			ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
			defer cancel()
			clients := []*ClientManager{managerFixture(t), managerFixture(t)}
			for i, m := range clients {
				rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": server.URL, "name": "peer-test", "code": mintInvite(t, g)}, clientLogin(t, m))
				if rec.Code != 200 {
					t.Fatal(rec.Body.String())
				}
				done := make(chan struct{})
				go func() { m.maintain(ctx); close(done) }()
				t.Cleanup(func() {
					cancel()
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("peer maintainer leak", i)
					}
				})
			}
			backend, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			go func() {
				for {
					conn, err := backend.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
						data, err := io.ReadAll(io.LimitReader(conn, 1<<20))
						if err == nil {
							_, _ = conn.Write(append([]byte("reply:"), data...))
						}
					}()
				}
			}()
			source, dest := clients[0], clients[1]
			auth := clientLogin(t, source)
			if r := call(source.Handler(), "POST", "/api/services", TCPService{Name: "echo", Target: backend.Addr().String(), Enabled: true}, nil); r.Code != 401 {
				t.Fatal("anonymous service declaration")
			}
			r := call(source.Handler(), "POST", "/api/services", TCPService{Name: "echo", Target: backend.Addr().String(), Enabled: true}, auth)
			if r.Code != 200 {
				t.Fatal(r.Body.String())
			}
			service := source.peering.report().Services[0]
			waitFor(t, func() bool {
				g.peering.mu.Lock()
				defer g.peering.mu.Unlock()
				return len(g.peering.catalog[source.snapshot().NodeID].Services) > 0
			})
			reserved, _ := net.Listen("tcp", "127.0.0.1:0")
			address := reserved.Addr().String()
			reserved.Close()
			rule := PeerRule{Name: "TCP test", Provider: source.snapshot().NodeID, Consumer: dest.snapshot().NodeID, Service: service.ID, Listen: address, Mode: mode, Enabled: true}
			admin, csrf := login(t, g)
			headers := map[string]string{"Cookie": admin, "X-CSRF-Token": csrf}
			if rec := call(g.ConsoleHandler(), "POST", "/api/peers", rule, map[string]string{"Cookie": admin}); rec.Code != 403 {
				t.Fatal("missing CSRF accepted")
			}
			created := call(g.ConsoleHandler(), "POST", "/api/peers", rule, headers)
			if created.Code != 200 {
				t.Fatal(created.Body.String())
			}
			json.Unmarshal(created.Body.Bytes(), &rule)
			until := time.Now().Add(30 * time.Second)
			var ready PeerStatus
			for time.Now().Before(until) {
				for _, s := range dest.peering.report().Statuses {
					if s.Rule == rule.ID && s.State == "ready" {
						ready = s
					}
				}
				if ready.State == "ready" {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if ready.State != "ready" {
				t.Fatal("peer not ready", source.peering.report().Statuses, dest.peering.report().Statuses)
			}
			if ready.Path.Security != "WireGuard" {
				t.Fatal("unencrypted peer path")
			}
			if mode == "direct" && ready.Path.Kind != "direct" {
				t.Fatal("direct mode relayed")
			}
			if mode != "direct" && ready.Path.Carrier != "HTTPS" {
				t.Fatal("fallback not selected")
			}
			payload := make([]byte, 256<<10)
			rand.Read(payload)
			conn, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
			_, err = conn.Write(payload)
			if err != nil {
				t.Fatal(err)
			}
			conn.(*net.TCPConn).CloseWrite()
			got, err := io.ReadAll(conn)
			conn.Close()
			if err != nil || !bytes.Equal(got, append([]byte("reply:"), payload...)) {
				t.Fatal("TCP half-close/payload failed", len(got), err)
			}
			g.peering.mu.Lock()
			relayed := g.peering.pairs[rule.ID].bytes.Load()
			g.peering.mu.Unlock()
			if mode == "direct" && relayed != 0 {
				t.Fatal("P2P business unexpectedly used gateway relay", relayed)
			}
			if mode != "direct" && relayed < uint64(len(payload)) {
				t.Fatal("HTTPS fallback did not carry business data")
			}
			// Reconnect keeps the authorization but must negotiate fresh keys/path ID.
			oldPath := ready.Path.ID
			if rec := call(dest.Handler(), "POST", "/api/reconnect", nil, clientLogin(t, dest)); rec.Code != 200 {
				t.Fatal(rec.Body.String())
			}
			deadline := time.Now().Add(25 * time.Second)
			recovered := false
			for time.Now().Before(deadline) {
				for _, s := range dest.peering.report().Statuses {
					if s.State == "ready" && s.Path != nil && s.Path.ID != oldPath {
						recovered = true
					}
				}
				if recovered {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if !recovered {
				t.Fatal("peer did not reestablish fresh encrypted path")
			}
			// Only assigned nodes and the exact revision can join signaling.
			bad := httptest.NewRequest("GET", "https://console/node-api/peer/"+rule.ID+"?revision=old", nil)
			bad.Header.Set("X-Node-ID", dest.snapshot().NodeID)
			bad.Header.Set("Authorization", "Bearer "+dest.snapshot().Token)
			rec := httptest.NewRecorder()
			g.ConsoleHandler().ServeHTTP(rec, bad)
			if rec.Code != 403 {
				t.Fatal("stale authorization accepted")
			}
			idle, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer idle.Close()
			idle.Write([]byte("pending"))
			if rec := call(g.ConsoleHandler(), "DELETE", "/api/peers/"+rule.ID, nil, headers); rec.Code != 200 {
				t.Fatal(rec.Body.String())
			}
			idle.SetReadDeadline(time.Now().Add(8 * time.Second))
			b := make([]byte, 32)
			_, err = idle.Read(b)
			if err == nil {
				t.Fatal("revoked stream remained usable")
			}
			if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal("revocation did not close live stream")
			}
			waitFor(t, func() bool {
				c, e := net.DialTimeout("tcp", address, 100*time.Millisecond)
				if c != nil {
					c.Close()
				}
				return e != nil
			})
			if len(g.store.snapshot().PeerRules) != 0 {
				t.Fatal("rule not removed")
			}
			restarted, err := NewClientManager(source.config)
			if err != nil || len(restarted.peering.report().Services) != 1 {
				t.Fatal("service declaration did not persist", err)
			}
			if mode == "https" {
				for _, f := range []string{"/api/peers", "/node-api/peer-config"} {
					rec := call(g.ConsoleHandler(), "GET", f, nil, nil)
					if f == "/api/peers" && rec.Code != 401 {
						t.Fatal("catalog leaked")
					}
				}
			}
		})
	}
}
