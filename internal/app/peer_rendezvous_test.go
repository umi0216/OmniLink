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
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		defer mu.RUnlock()
		if r.Header.Get("Authorization") != "Bearer enrolled-token" {
			http.Error(w, "unauthorized", 401)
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
	order := peerRendezvousEndpoints(a, "same-rule", 0)
	if !slices.Equal(order, peerRendezvousEndpoints(b, "same-rule", 0)) {
		t.Fatal("registration preference changed rendezvous ranking")
	}
	m := managerFixture(t)
	m.identity = a
	for failed := uint64(0); failed < 3; failed++ {
		selected := m.selectPeerCoordinator(context.Background(), b, "same-rule", failed)
		if selected.GatewayURL != order[failed].URL || !selected.localRendezvous {
			t.Fatal("failed negotiation did not rotate a verified entry", failed)
		}
		if m.snapshot().GatewayURL != a.GatewayURL {
			t.Fatal("peer choice rewrote registration")
		}
	}
	mu.Lock()
	local = false
	mu.Unlock()
	if m.selectPeerCoordinator(context.Background(), a, "same-rule", 0).localRendezvous {
		t.Fatal("legacy coordinator capability fabricated")
	}
}
