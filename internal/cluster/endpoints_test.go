package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestClusterFallbackUsesPinnedIndependentControlEndpoint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, ka, _ := ed25519.GenerateKey(nil)
	_, kb, _ := ed25519.GenerateKey(nil)
	var rejected atomic.Int32
	unavailable := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rejected.Add(1); http.Error(w, "unavailable", 503) }))
	defer unavailable.Close()
	var target atomic.Pointer[clusterStreams]
	available := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { target.Load().ServeHTTP(w, r) }))
	defer available.Close()
	pin := func(s *httptest.Server) string {
		h := sha256.Sum256(s.Certificate().Raw)
		return hex.EncodeToString(h[:])
	}
	peers := []Peer{{ID: "a", PublicKey: base64.RawURLEncoding.EncodeToString(ka.Public().(ed25519.PublicKey))}, {ID: "b", PublicKey: base64.RawURLEncoding.EncodeToString(kb.Public().(ed25519.PublicKey)), URL: unavailable.URL, Pin: pin(unavailable), ControlURL: available.URL, ControlPin: pin(available)}}
	a, e := newClusterStreams(ctx, Config{ID: "a", Network: "transport-fallback-test", Peers: peers}, ka)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := newClusterStreams(ctx, Config{ID: "b", Network: "transport-fallback-test", Peers: peers}, kb)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	target.Store(b)
	a.start()
	for end := time.Now().Add(5 * time.Second); ; {
		a.mu.Lock()
		session := a.sessions["b"]
		a.mu.Unlock()
		if session != nil && !session.IsClosed() {
			if rejected.Load() == 0 {
				t.Fatal("primary endpoint not tried")
			}
			if _, err := session.Ping(); err != nil {
				t.Fatal(err)
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("independent endpoint not connected", a.diagnosticSnapshot())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A familiar listener with a different pin must not be trusted.
	peers[1].Pin = string(make([]byte, 64))
	if validEndpoint(Endpoint{peers[1].URL, peers[1].Pin}) {
		t.Fatal("invalid pin accepted")
	}
}
