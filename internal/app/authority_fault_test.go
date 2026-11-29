package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"stunturn/internal/cluster"
	"stunturn/internal/control"
)

func replicatedCoordinators(t *testing.T) (context.Context, []*Gateway, []*httptest.Server, func(int)) {
	return replicatedCoordinatorsWithResourceVersion(t, nil)
}
func replicatedCoordinatorsWithResourceVersion(t *testing.T, versions map[string]int) (context.Context, []*Gateway, []*httptest.Server, func(int)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	gs := []*Gateway{}
	servers := []*httptest.Server{}
	keys := []ed25519.PrivateKey{}
	peers := []ClusterPeer{}
	trust := []control.Peer{}
	for _, id := range []string{"a", "b", "c"} {
		cfg := testConfig(t)
		cfg.Nodes = map[string]NodePolicy{}
		cfg.EnrollmentCertificate = filepath.Join(t.TempDir(), "console.crt")
		g, err := NewGateway(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = g.store.splitExecution(); err != nil {
			t.Fatal(err)
		}
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/cluster/transport" {
				g.cluster.ServeHTTP(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, control.InternalPrefix) {
				if version, override := versions[id]; override && r.URL.Path == control.InternalPrefix+"ping" {
					result := httptest.NewRecorder()
					g.plane.ServeHTTP(result, r)
					if result.Code == 200 {
						var value map[string]any
						json.Unmarshal(result.Body.Bytes(), &value)
						value["resource_version"] = version
						w.Header().Set("Content-Type", "application/json")
						json.NewEncoder(w).Encode(value)
						return
					}
					w.WriteHeader(result.Code)
					w.Write(result.Body.Bytes())
					return
				}
				g.plane.ServeHTTP(w, r)
				return
			}
			g.ConsoleHandler().ServeHTTP(w, r)
		}))
		if err = os.WriteFile(cfg.EnrollmentCertificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		_, key, _ := ed25519.GenerateKey(nil)
		sum := sha256.Sum256(s.Certificate().Raw)
		pin := hex.EncodeToString(sum[:])
		public := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		peers = append(peers, ClusterPeer{ID: id, URL: s.URL, Pin: pin, PublicKey: public})
		trust = append(trust, control.Peer{ID: id, URL: s.URL, Pin: pin, PublicKey: public, Roles: []string{"controller", "coordinator", "gateway", "relay"}})
		gs = append(gs, g)
		servers = append(servers, s)
		keys = append(keys, key)
		t.Cleanup(func() { cancel(); g.closeReverse(); s.Close() })
	}
	once := make([]sync.Once, len(gs))
	stop := func(i int) { once[i].Do(func() { gs[i].cluster.Close() }) }
	t.Cleanup(func() {
		cancel()
		for i := range gs {
			stop(i)
		}
	})
	for i, g := range gs {
		n, err := newNodeCluster(ctx, ClusterConfig{ID: peers[i].ID, Network: "authority-fault-network", Directory: t.TempDir(), Bootstrap: i == 0, Peers: peers, LeaderPreference: []string{}}, keys[i], g.store)
		if err != nil {
			t.Fatal(err)
		}
		g.cluster = n
		p, err := newNodePlane(PlaneConfig{ID: peers[i].ID, Network: "authority-fault-network", Mode: "raft", Peers: trust, CacheSeconds: 30}, keys[i], g.store, n, g, true)
		if err != nil {
			t.Fatal(err)
		}
		if len(versions) > 0 {
			original := p.channel.UsePeerTransport
			p.channel.UsePeerTransport = func(id string) bool {
				if _, override := versions[id]; override {
					return false
				}
				return original(id)
			}
		}
		g.plane = p
	}
	for _, g := range gs {
		go g.cluster.Run(ctx, nil)
		go g.plane.run(ctx)
	}
	waitFor(t, func() bool {
		for _, g := range gs {
			if !g.plane.cached() {
				return false
			}
		}
		return true
	})
	return ctx, gs, servers, stop
}

func TestAuthorityLossPreservesBusinessUntilLeaseExpiry(t *testing.T) {
	for _, mode := range []string{"https", "direct"} {
		t.Run(mode, func(t *testing.T) {
			ctx, gs, servers, stop := replicatedCoordinators(t)
			g := gs[0]
			g.config.Connectivity.Enabled = mode == "direct"
			m := managerFixture(t)
			m.config.CoordinatorConnections = 1
			rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[0].URL, "name": "fault-test", "code": mintInvite(t, g)}, clientLogin(t, m))
			if rec.Code != 200 {
				t.Fatal(rec.Code, rec.Body.String())
			}
			go m.maintain(ctx)
			id := m.snapshot().NodeID
			// ICE setup may take longer than the generic eight-second state
			// helper. Keep a bounded protocol-sized budget and require an actual
			// direct path, not just the presence of a WireGuard session.
			readyUntil := time.Now().Add(35 * time.Second)
			ready := false
			for time.Now().Before(readyUntil) {
				g.mu.RLock()
				ready = g.reverse[id] != nil
				if mode == "direct" {
					path := g.paths[id]
					ready = ready && path != nil && path.observe().Kind == "direct"
				}
				g.mu.RUnlock()
				if ready {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if !ready {
				t.Fatal("business path setup timed out", g.nodes())
			}
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/healthz" {
					w.WriteHeader(200)
					return
				}
				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				for {
					kind, data, err := ws.Read(r.Context())
					if err != nil {
						return
					}
					if ws.Write(r.Context(), kind, data) != nil {
						return
					}
				}
			}))
			defer backend.Close()
			rule := ProxyRule{ID: "fault-proxy", Name: "fault", Domains: []string{"fault.example.com"}, Algorithm: "round_robin", Enabled: true, HealthPath: "/healthz", Backends: []Backend{{NodeID: id, Target: backend.URL, Weight: 1}}}
			if err := g.store.update(func(d *DiskState) error { d.Rules = append(d.Rules, rule); return nil }); err != nil {
				t.Fatal(err)
			}
			g.checkBackends(ctx)
			public := httptest.NewServer(g.PublicHandler())
			defer public.Close()
			open := func() *websocket.Conn {
				ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(public.URL, "http")+"/ws", &websocket.DialOptions{Host: "fault.example.com"})
				if err != nil {
					t.Fatal(err)
				}
				return ws
			}
			ws := open()
			defer ws.CloseNow()
			echo := func(ws *websocket.Conn) {
				check, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				if err := ws.Write(check, websocket.MessageText, []byte("continuous-payload")); err != nil {
					t.Fatal(err)
				}
				_, b, err := ws.Read(check)
				if err != nil || string(b) != "continuous-payload" {
					t.Fatal("business interrupted", string(b), err)
				}
			}
			echo(ws)
			var leader *cluster.Node
			for _, other := range gs {
				if other.cluster.Quorum() == nil {
					leader = other.cluster
				}
			}
			if leader == nil {
				t.Fatal("missing leader")
			}
			target := "c"
			if leader.Configuration().ID == target {
				target = "b"
			}
			if err := leader.Transfer(target); err != nil {
				t.Fatal(err)
			}
			echo(ws)
			if mode == "direct" {
				g.mu.RLock()
				base := g.reverse[id]
				path := g.paths[id]
				g.mu.RUnlock()
				base.session.Close()
				time.Sleep(time.Second)
				echo(ws)
				g.mu.RLock()
				same := g.paths[id] == path
				g.mu.RUnlock()
				if !same {
					t.Fatal("control reconnect replaced healthy WireGuard path")
				}
			}
			waitFor(t, func() bool { return g.plane.until().After(time.Now().Add(25 * time.Second)) })
			stop(1)
			stop(2)
			deadline := time.Now().Add(8 * time.Second)
			for g.cluster.Quorum() == nil && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if g.cluster.Quorum() == nil {
				t.Fatal("minority remained writable")
			}
			if err := g.store.update(func(*DiskState) error { return nil }); err == nil {
				t.Fatal("minority accepted authority mutation")
			}
			echo(ws)
			other := open()
			echo(other)
			other.CloseNow()
			cookie, _ := login(t, g)
			rec = call(g.ConsoleHandler(), "GET", "/api/operations/"+id+"/info", nil, map[string]string{"Cookie": cookie})
			if rec.Code != 503 {
				t.Fatal("remote management used stale authority", rec.Code)
			}
			for g.plane.cached() {
				echo(ws)
				time.Sleep(250 * time.Millisecond)
			}
			check, done := context.WithTimeout(ctx, 4*time.Second)
			defer done()
			_, _, err := ws.Read(check)
			if err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("expired authority did not close business", err)
			}
		})
	}
}
