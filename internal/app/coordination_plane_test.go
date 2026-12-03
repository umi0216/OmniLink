package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"stunturn/internal/control"
)

func activePair(t *testing.T) (context.Context, []*Gateway, []*httptest.Server) {
	return activePairOptions(t, false, false)
}
func activePairOptions(t *testing.T, discovery, blockRendezvous bool, intercept ...func(http.ResponseWriter, *http.Request) bool) (context.Context, []*Gateway, []*httptest.Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	gs := []*Gateway{}
	servers := []*httptest.Server{}
	keys := []ed25519.PrivateKey{}
	peers := []control.Peer{}
	for _, id := range []string{"a", "b"} {
		c := testConfig(t)
		c.Nodes = map[string]NodePolicy{}
		c.EnrollmentCertificate = filepath.Join(t.TempDir(), "console.crt")
		g, err := NewGateway(c)
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, handle := range intercept {
				if handle(w, r) {
					return
				}
			}
			if blockRendezvous && r.URL.Path == control.InternalPrefix+"peer" {
				http.Error(w, "injected unreachable internal rendezvous", http.StatusServiceUnavailable)
				return
			}
			if strings.HasPrefix(r.URL.Path, control.InternalPrefix) {
				g.plane.ServeHTTP(w, r)
				return
			}
			g.ConsoleHandler().ServeHTTP(w, r)
		}))
		if err = os.WriteFile(c.EnrollmentCertificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		_, key, _ := ed25519.GenerateKey(nil)
		sum := sha256.Sum256(s.Certificate().Raw)
		roles := []string{"coordinator", "gateway", "relay"}
		if id == "a" {
			roles = append(roles, "controller")
		}
		peers = append(peers, control.Peer{ID: id, URL: s.URL, Pin: hex.EncodeToString(sum[:]), PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), Roles: roles})
		if discovery {
			peers[len(peers)-1].DiscoverURL = s.URL
			peers[len(peers)-1].DiscoverPin = hex.EncodeToString(sum[:])
		}
		keys = append(keys, key)
		gs = append(gs, g)
		servers = append(servers, s)
		t.Cleanup(func() {
			cancel()
			g.closeReverse()
			g.peering.mu.Lock()
			for _, p := range g.peering.pairs {
				p.close()
			}
			g.peering.mu.Unlock()
			s.Close()
		})
	}
	for i, g := range gs {
		mode := "local"
		if i == 1 {
			mode = "remote"
		}
		p, err := newNodePlane(PlaneConfig{ID: peers[i].ID, Network: "test-network-active", Mode: mode, Peers: peers, CacheSeconds: 15}, keys[i], g.store, nil, g, true)
		if err != nil {
			t.Fatal(err)
		}
		g.plane = p
	}
	for _, g := range gs {
		go g.plane.run(ctx)
	}
	waitFor(t, func() bool { return gs[1].plane.cached() })
	return ctx, gs, servers
}

func TestActiveCrossCoordinatorPeerAndAuthority(t *testing.T) {
	testCrossCoordinatorPeer(t, false, false)
}
func TestPeerRendezvousSurvivesUnavailableInternalForward(t *testing.T) {
	testCrossCoordinatorPeer(t, true, false)
}
func TestPeerRendezvousRecoversAfterAsymmetricAdmissionRetry(t *testing.T) {
	testCrossCoordinatorPeer(t, true, true)
}
func testCrossCoordinatorPeer(t *testing.T, blocked, transientReject bool) {
	var rejected atomic.Bool
	ctx, gs, servers := activePairOptions(t, blocked, blocked, func(w http.ResponseWriter, r *http.Request) bool {
		// Startup may admit one participant before the other's report or
		// authorization view is ready. Only one side increments its retry
		// count; that must not move it away from a reachable rendezvous.
		if transientReject && strings.HasPrefix(r.URL.Path, "/node-api/peer/") && rejected.CompareAndSwap(false, true) {
			http.Error(w, "injected startup admission rejection", http.StatusForbidden)
			return true
		}
		return false
	})
	clients := []*ClientManager{managerFixture(t), managerFixture(t)}
	for i, m := range clients {
		m.config.CoordinatorConnections = 1
		rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[i].URL, "name": "cross-coordinator", "code": mintInvite(t, gs[i])}, clientLogin(t, m))
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
		done := make(chan struct{})
		go func() { defer close(done); m.maintain(ctx) }()
		t.Cleanup(func() {
			select {
			case <-done:
			case <-time.After(time.Second):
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
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	source, dest := clients[0], clients[1]
	rec := call(source.Handler(), "POST", "/api/services", TCPService{Name: "echo", Target: backend.Addr().String(), Enabled: true}, clientLogin(t, source))
	if rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	service := source.peering.report().Services[0]
	waitFor(t, func() bool {
		gs[1].peering.mu.Lock()
		defer gs[1].peering.mu.Unlock()
		return len(gs[1].peering.catalog[source.snapshot().NodeID].Services) == 1
	})
	reserved, _ := net.Listen("tcp", "127.0.0.1:0")
	address := reserved.Addr().String()
	reserved.Close()
	rule := PeerRule{Name: "cross", Provider: source.snapshot().NodeID, Consumer: dest.snapshot().NodeID, Service: service.ID, Listen: address, Mode: "https", Enabled: true}
	cookie, csrf := login(t, gs[1])
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	rec = call(gs[1].ConsoleHandler(), "POST", "/api/peers", rule, headers)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	json.Unmarshal(rec.Body.Bytes(), &rule)
	if blocked {
		for _, g := range gs {
			denied := call(g.ConsoleHandler(), "GET", "/node-api/peer/"+rule.ID+"?revision="+rule.Revision, nil, map[string]string{localRendezvousHeader: "local"})
			if denied.Code != 401 && denied.Code != 403 {
				t.Fatal("local rendezvous bypassed identity", denied.Code)
			}
		}
	}
	deadline := time.Now().Add(25 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		for _, s := range dest.peering.report().Statuses {
			if s.State == "ready" {
				ready = true
			}
		}
		if ready {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("cross-coordinator path unavailable", source.peering.report().Statuses, dest.peering.report().Statuses)
	}
	if transientReject && !rejected.Load() {
		t.Fatal("startup admission fault was not exercised")
	}
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err = io.ReadFull(conn, b); err != nil || string(b) != "hello" {
		t.Fatal("cross-coordinator payload", string(b), err)
	}
	// A policy revision written through B is committed at A and revoked at both.
	rec = call(gs[1].ConsoleHandler(), "DELETE", "/api/peers/"+rule.ID, nil, headers)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	if _, err = conn.Read(b); err == nil {
		t.Fatal("revoked session survived")
	}
}

func TestExecutionNotReplicatedOrQuorumGated(t *testing.T) {
	_, gs, _ := activePair(t)
	if err := gs[0].store.update(func(d *DiskState) error {
		d.Certificates = append(d.Certificates, Certificate{Domain: "example.test", OwnerID: "a", Status: "issued", Installed: true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(gs[1].store.snapshot().Certificates) == 1 })
	if gs[1].store.snapshot().Certificates[0].Installed {
		t.Fatal("remote certificate installation fabricated")
	}
	before := gs[0].store.authority.Snapshot().Revision
	if err := gs[0].store.updateExecution(func(d *DiskState) error { audit(d, "runtime", "event"); return nil }); err != nil {
		t.Fatal(err)
	}
	if gs[0].store.authority.Snapshot().Revision != before || len(gs[0].store.authority.Snapshot().Events) != 0 {
		t.Fatal("runtime mutated authority")
	}
	if err := gs[0].store.updateExecution(func(d *DiskState) error { d.Nodes = nil; d.Certificates = nil; return nil }); err == nil {
		t.Fatal("runtime authority bypass")
	}
}

func TestProxyUsesRemoteCoordinatorSession(t *testing.T) {
	ctx, gs, servers := activePair(t)
	m := managerFixture(t)
	rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[0].URL, "name": "remote-proxy", "code": mintInvite(t, gs[0])}, clientLogin(t, m))
	if rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	go m.maintain(ctx)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("remote-session")) }))
	defer backend.Close()
	id := m.snapshot().NodeID
	waitFor(t, func() bool { return len(gs[1].plane.nodeSources(id)) > 0 })
	gs[1].mu.RLock()
	local := gs[1].reverse[id]
	gs[1].mu.RUnlock()
	if local != nil {
		t.Fatal("fixture unexpectedly registered with both coordinators")
	}
	rule := ProxyRule{ID: "remote", Name: "remote", Domains: []string{"remote.example.com"}, Algorithm: "round_robin", Enabled: true, HealthPath: "/", Backends: []Backend{{NodeID: id, Target: backend.URL, Weight: 1}}}
	if err := gs[1].store.update(func(d *DiskState) error { d.Rules = append(d.Rules, rule); return nil }); err != nil {
		t.Fatal(err)
	}
	gs[1].checkBackends(ctx)
	rec = call(gs[1].PublicHandler(), "GET", "http://remote.example.com/", nil, nil)
	if rec.Code != 200 || rec.Body.String() != "remote-session" {
		t.Fatal("remote session proxy failed", rec.Code, rec.Body.String())
	}
}

func TestEntryPolicyExcludesUnrelatedAuthority(t *testing.T) {
	d := DiskState{Revision: 12, Nodes: []EnrolledNode{{ID: "published", Token: "route-token"}, {ID: "unrelated", Token: "secret"}}, JoinCodes: []JoinCode{{Hash: "join-secret"}}, DNSProviders: []DNSProvider{{KeyHint: "secret-hint"}}, Certificates: []Certificate{{Domain: "private.example.com"}}, Rules: []ProxyRule{{Backends: []Backend{{NodeID: "published"}}}}, MembershipOperations: []membershipOperation{{State: "pending"}}}
	projected := entryPolicy(d, control.Peer{Roles: []string{"gateway"}})
	if len(projected.Nodes) != 1 || projected.Nodes[0].ID != "published" || len(projected.JoinCodes) != 0 || len(projected.DNSProviders) != 0 || len(projected.Certificates) != 0 || len(projected.MembershipOperations) != 0 {
		t.Fatal("entry received unrelated authority")
	}
}
