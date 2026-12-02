package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"time"

	"stunturn/internal/security"
	"stunturn/internal/storage"
)

// Discover only through an enrolled, pinned coordinator. Never trust a redirect.
func (m *ClientManager) selectCoordinator(ctx context.Context, state clientIdentity, generation uint64) clientIdentity {
	return m.discoverCoordinator(ctx, state, generation, true)
}
func (m *ClientManager) discoverCoordinator(ctx context.Context, state clientIdentity, generation uint64, persist bool) clientIdentity {
	state.localRendezvous = false
	endpoints := append([]CoordinatorEndpoint{{URL: state.GatewayURL, Pin: state.Pin}}, state.Coordinators...)
	seen := map[string]bool{}
	for _, endpoint := range endpoints {
		if seen[endpoint.URL] {
			continue
		}
		seen[endpoint.URL] = true
		client, err := security.PinnedClient(endpoint.URL, endpoint.Pin)
		if err != nil {
			continue
		}
		check, cancel := context.WithTimeout(ctx, 3*time.Second)
		request, err := http.NewRequestWithContext(check, "GET", endpoint.URL+"/node-api/cluster", nil)
		if err != nil {
			cancel()
			client.CloseIdleConnections()
			continue
		}
		request.Header.Set("Authorization", "Bearer "+state.Token)
		request.Header.Set("X-Node-ID", state.NodeID)
		response, err := client.Do(request)
		if err != nil {
			cancel()
			client.CloseIdleConnections()
			continue
		}
		var result struct {
			ActiveActive    bool                  `json:"active_active"`
			LocalRendezvous bool                  `json:"peer_rendezvous_local"`
			Leader          CoordinatorEndpoint   `json:"leader"`
			Endpoints       []CoordinatorEndpoint `json:"endpoints"`
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&result)
		response.Body.Close()
		cancel()
		client.CloseIdleConnections()
		if response.StatusCode != 200 || err != nil || len(result.Endpoints) > 256 {
			continue
		}
		valid := result.ActiveActive
		for _, e := range result.Endpoints {
			if _, err := security.NormalizeOrigin(e.URL); err != nil || len(e.Pin) != 64 {
				valid = false
				break
			}
			if e == result.Leader {
				valid = true
			}
		}
		if !valid {
			continue
		}
		if result.ActiveActive {
			state.ActiveActive = true
			state.GatewayURL = endpoint.URL
			state.Pin = endpoint.Pin
		} else {
			state.GatewayURL = result.Leader.URL
			state.Pin = result.Leader.Pin
		}
		state.Coordinators = result.Endpoints
		state.localRendezvous = result.ActiveActive && result.LocalRendezvous && slices.Contains(result.Endpoints, endpoint)
		if !persist {
			return state
		}
		m.joinMu.Lock()
		m.mu.Lock()
		if m.generation == generation && m.identity.Token == state.Token {
			next := m.identity
			next.GatewayURL = state.GatewayURL
			next.Pin = state.Pin
			next.ActiveActive = state.ActiveActive
			next.Coordinators = state.Coordinators
			changed := next.GatewayURL != m.identity.GatewayURL || next.Pin != m.identity.Pin || next.ActiveActive != m.identity.ActiveActive || !slices.Equal(next.Coordinators, m.identity.Coordinators)
			if !changed || storage.WriteJSON(m.config.StatePath, next) == nil {
				m.identity = next
			}
		}
		m.mu.Unlock()
		m.joinMu.Unlock()
		return state
	}
	return state
}
