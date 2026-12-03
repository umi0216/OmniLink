package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

func TestPeerRendezvousChoiceIsSharedAndDoesNotChangeRegistration(t *testing.T) {
	var mu sync.RWMutex
	var endpoints []CoordinatorEndpoint
	var local bool = true
	var unavailable string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		defer mu.RUnlock()
		if r.Header.Get("Authorization") != "Bearer enrolled-token" {
			http.Error(w, "unauthorized", 401)
			return
		}
		if "https://"+r.Host == unavailable {
			http.Error(w, "discovery unavailable", http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"active_active": true, "peer_rendezvous_local": local, "endpoints": endpoints})
	})
	for range 3 {
		s := httptest.NewTLSServer(handler)
		t.Cleanup(s.Close)
		pin := sha256.Sum256(s.Certificate().Raw)
		mu.Lock()
		endpoints = append(endpoints, CoordinatorEndpoint{URL: s.URL, Pin: hex.EncodeToString(pin[:])})
		mu.Unlock()
	}
	a := clientIdentity{ActiveActive: true, GatewayURL: endpoints[0].URL, Pin: endpoints[0].Pin, Coordinators: endpoints, NodeID: "a", Token: "enrolled-token"}
	b := a
	b.GatewayURL, b.Pin = endpoints[2].URL, endpoints[2].Pin
	b.Coordinators = slices.Clone(endpoints)
	slices.Reverse(b.Coordinators)
	order := peerRendezvousEndpoints(a, "same-rule")
	if !slices.Equal(order, peerRendezvousEndpoints(b, "same-rule")) {
		t.Fatal("registration preference changed rendezvous ranking")
	}
	m := managerFixture(t)
	m.identity = a
	for range 3 {
		selected := m.selectPeerCoordinator(context.Background(), b, "same-rule")
		if selected.GatewayURL != order[0].URL || !selected.localRendezvous {
			t.Fatal("retry changed reachable shared rendezvous")
		}
		if m.snapshot().GatewayURL != a.GatewayURL {
			t.Fatal("peer choice rewrote registration")
		}
	}
	mu.Lock()
	unavailable = order[0].URL
	mu.Unlock()
	fallback := m.selectPeerCoordinator(context.Background(), b, "same-rule")
	if fallback.GatewayURL != order[1].URL || !fallback.localRendezvous {
		t.Fatal("unavailable discovery did not select next pinned entry")
	}
	mu.Lock()
	unavailable = ""
	mu.Unlock()
	if m.selectPeerCoordinator(context.Background(), fallback, "same-rule").GatewayURL != order[0].URL {
		t.Fatal("recovered preferred entry was excluded by previous fallback")
	}
	mu.Lock()
	local = false
	mu.Unlock()
	if m.selectPeerCoordinator(context.Background(), a, "same-rule").localRendezvous {
		t.Fatal("legacy coordinator capability fabricated")
	}
}
