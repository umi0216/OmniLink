package app

import (
	"stunturn/internal/mesh"
	"stunturn/internal/transport/transit"
)

type meshSessions struct {
	Expected int `json:"expected"`
	Ready    int `json:"ready"`
}

// Interface readiness is separate from authorized business-session readiness.
// Only the matching current rule/revision and attached endpoint count as ready.
func (m *ClientManager) meshSessionState(view map[string]any) {
	view["interface_state"] = view["state"]
	if m.peering == nil {
		return
	}
	attached := map[string]bool{}
	if counters, ok := view["traffic"].(mesh.Metrics); ok {
		for _, l := range counters.Links {
			attached[l.ID] = true
		}
	}
	scope, scoped := view["config"].(meshConfig)
	summary := meshSessions{}
	m.peering.mu.Lock()
	rules := map[string]PeerRule{}
	statuses := map[string]PeerStatus{}
	for id, p := range m.peering.rules {
		rules[id] = p
		statuses[id] = m.peering.statuses[id]
	}
	m.peering.mu.Unlock()
	node := m.snapshot().NodeID
	transitPaths := map[string]bool{}
	var transitStats transit.Stats
	transitLegs := 0
	for id, rule := range rules {
		if !rule.Enabled || rule.Protocol != "route" || scoped && (rule.Targets == nil || rule.Targets.Network != scope.Network || rule.Targets.RoutingDomain != scope.Ownership.RoutingDomain) {
			continue
		}
		summary.Expected++
		status := statuses[id]
		if packetIntermediate(rule, node) {
			transitLegs++
			attached[id] = m.meshAttached(rule)
			key := packetRouteKey(rule)
			if _, ok := transitPaths[key]; !ok {
				transitPaths[key] = attached[id]
				if n, e := m.meshRuntimeFor(rule); e == nil {
					v := n.transitHub().Snapshot(key)
					transitStats.Forwarded += v.Forwarded
					transitStats.Denied += v.Denied
					transitStats.Dropped += v.Dropped
					transitStats.TTLExpired += v.TTLExpired
				}
			}
		}
		if status.State == "ready" && status.Revision == rule.Revision && attached[id] {
			summary.Ready++
		}
	}
	if len(transitPaths) > 0 {
		ready := 0
		for _, v := range transitPaths {
			if v {
				ready++
			}
		}
		view["transit"] = map[string]any{"expected": len(transitPaths), "ready": ready, "traffic": transitStats}
		if scoped && scope.Enabled && scope.Transit && transitLegs == summary.Expected && ready == len(transitPaths) && view["state"] == "waiting" {
			view["state"] = "transit"
			if view["error"] == "等待已授权对端接入" {
				view["error"] = ""
			}
		}
	}
	view["sessions"] = summary
	if view["state"] == "ready" {
		if summary.Expected == 0 {
			view["state"] = "idle"
		} else if summary.Ready < summary.Expected {
			view["state"] = "degraded"
		}
	}
}
