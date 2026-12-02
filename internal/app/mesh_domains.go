package app

import (
	"context"
	"errors"
	"sort"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/platform/network"
)

// Runtime selection is keyed by authority domain, never by an IP address. The
// default instance retains the existing on-disk configuration during migration.
func meshDomainKey(network, domain string) string { return network + "\x00" + domain }
func (m *ClientManager) meshRuntimes() []*nativeMesh {
	m.meshMu.RLock()
	keys := make([]string, 0, len(m.meshDomains))
	for key := range m.meshDomains {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]*nativeMesh, 0, len(keys)+1)
	if m.native != nil {
		out = append(out, m.native)
	}
	for _, key := range keys {
		out = append(out, m.meshDomains[key])
	}
	m.meshMu.RUnlock()
	return out
}
func (m *ClientManager) meshRuntimeFor(p PeerRule) (*nativeMesh, error) {
	if p.Sources == nil || p.Targets == nil || p.Sources.Network != p.Targets.Network || p.Sources.RoutingDomain != p.Targets.RoutingDomain {
		return nil, errors.New("native routing domain mismatch")
	}
	key := meshDomainKey(p.Targets.Network, p.Targets.RoutingDomain)
	m.meshMu.RLock()
	n := m.meshDomains[key]
	m.meshMu.RUnlock()
	if m.native != nil {
		m.native.mu.Lock()
		matches := meshDomainKey(m.native.Config.Network, m.native.Config.Ownership.RoutingDomain) == key
		m.native.mu.Unlock()
		if matches {
			if n != nil && n != m.native {
				return nil, errors.New("ambiguous native routing domain")
			}
			n = m.native
		}
	}
	if n == nil {
		return nil, errors.New("native routing domain unavailable")
	}
	return n, nil
}
func (m *ClientManager) meshAttached(p PeerRule) bool {
	if packetIntermediate(p, m.snapshot().NodeID) {
		n, e := m.meshRuntimeFor(p)
		return e == nil && n.transitHub().Ready(packetRouteKey(p))
	}
	n, err := m.meshRuntimeFor(p)
	if err != nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.router != nil && n.router.HasLink(p.ID)
}
func (m *ClientManager) meshOwnerEnabled(owner network.Owner) bool {
	for _, n := range m.meshRuntimes() {
		c := n.config()
		if c.Enabled && meshOwner(c, m.snapshot().NodeID) == owner {
			return true
		}
	}
	return false
}
func (m *ClientManager) meshOwnerConfigured(owner network.Owner) bool {
	for _, n := range m.meshRuntimes() {
		if meshOwner(n.config(), m.snapshot().NodeID) == owner {
			return true
		}
	}
	return false
}
func (m *ClientManager) otherMeshDomains(c meshConfig) map[string]bool {
	out := map[string]bool{}
	for _, n := range m.meshRuntimes() {
		v := n.config()
		if (c.Network == "" || v.Network == c.Network) && v.Ownership.RoutingDomain != c.Ownership.RoutingDomain {
			out[v.Ownership.RoutingDomain] = true
		}
	}
	return out
}
func bindingRoutingDomain(view *resourceState, b model.AccessBinding) string {
	if view == nil {
		return ""
	}
	g, ok := view.grant(b.Grant)
	if !ok || g.Sources == nil {
		return ""
	}
	return g.Sources.RoutingDomain
}

// Each worker owns only its router, DNS server and resource transaction. A
// collection change joins removed workers before allowing another instance.
func (m *ClientManager) maintainMesh(ctx context.Context) {
	if m.config.NetworkSocket == "" {
		return
	}
	type worker struct {
		cancel context.CancelFunc
		done   chan struct{}
	}
	running := map[*nativeMesh]worker{}
	stop := func(n *nativeMesh) { w := running[n]; w.cancel(); <-w.done; delete(running, n) }
	defer func() {
		for n := range running {
			stop(n)
		}
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		wanted := map[*nativeMesh]bool{}
		for _, n := range m.meshRuntimes() {
			wanted[n] = true
		}
		for n := range running {
			if !wanted[n] {
				stop(n)
			}
		}
		for n := range wanted {
			if _, exists := running[n]; exists {
				continue
			}
			run, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			running[n] = worker{cancel, done}
			go func(n *nativeMesh) { defer close(done); m.maintainMeshRuntime(run, n) }(n)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
