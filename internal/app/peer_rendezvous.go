package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"sort"
)

const localRendezvousHeader = "X-OmniLink-Rendezvous"

// Signaling errors are distinct from established carrier failures and local
// authorization errors. Only failed negotiation rotates the rendezvous choice.
type peerRendezvousError struct{ cause error }

func (e *peerRendezvousError) Error() string { return "对端协商未完成: " + e.cause.Error() }
func (e *peerRendezvousError) Unwrap() error { return e.cause }

// Both participants rank the same enrolled, pinned public endpoints by rule.
// This is per-session coordination: it does not rewrite registration preference,
// use the Raft leader, or assume any fixed coordinator count or node topology.
func peerRendezvousEndpoints(state clientIdentity, rule string, failures uint64) []CoordinatorEndpoint {
	endpoints := append([]CoordinatorEndpoint(nil), state.Coordinators...)
	endpoints = append(endpoints, CoordinatorEndpoint{URL: state.GatewayURL, Pin: state.Pin})
	seen := map[string]bool{}
	out := make([]CoordinatorEndpoint, 0, len(endpoints))
	for _, e := range endpoints {
		if e.URL != "" && !seen[e.URL] {
			seen[e.URL] = true
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a := sha256.Sum256([]byte(rule + "\x00" + out[i].URL))
		b := sha256.Sum256([]byte(rule + "\x00" + out[j].URL))
		return bytes.Compare(a[:], b[:]) > 0
	})
	if len(out) == 0 {
		return out
	}
	offset := int(failures % uint64(len(out)))
	return append(append([]CoordinatorEndpoint(nil), out[offset:]...), out[:offset]...)
}
func (m *ClientManager) selectPeerCoordinator(ctx context.Context, state clientIdentity, rule string, failures uint64) clientIdentity {
	endpoints := peerRendezvousEndpoints(state, rule, failures)
	if len(endpoints) == 0 {
		return state
	}
	state.GatewayURL, state.Pin = endpoints[0].URL, endpoints[0].Pin
	state.Coordinators = endpoints
	return m.discoverCoordinator(ctx, state, 0, false)
}
