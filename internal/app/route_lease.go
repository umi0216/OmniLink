package app

import (
	"context"
	"time"
)

func (g *Gateway) watchPublishedRoute(ctx context.Context, cancel context.CancelFunc, rule ProxyRule, backend Backend, host string, port int, ipEntry bool) {
	changes, unsubscribe := g.store.authority.Subscribe()
	defer unsubscribe()
	valid := func() bool {
		if !g.roleAllowed("gateway") {
			return false
		}
		for _, current := range g.store.authority.Snapshot().Rules {
			if current.ID != rule.ID || !current.Enabled {
				continue
			}
			matched := false
			if ipEntry {
				matched = (port == 443 && current.IPDefault) || (port != 443 && current.IPPort == port)
			} else {
				for _, domain := range current.Domains {
					matched = matched || domain == host
				}
			}
			if matched {
				for _, b := range current.Backends {
					if b.NodeID == backend.NodeID && b.Target == backend.Target {
						return true
					}
				}
			}
		}
		return false
	}
	if !valid() {
		cancel()
		return
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			if !valid() {
				cancel()
				return
			}
		case <-ticker.C:
			if !g.plane.cached() {
				cancel()
				return
			}
		}
	}
}
