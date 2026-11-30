package app

import "stunturn/internal/mesh"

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
	summary := meshSessions{}
	m.peering.mu.Lock()
	for id, rule := range m.peering.rules {
		if !rule.Enabled || rule.Protocol != "route" {
			continue
		}
		summary.Expected++
		status := m.peering.statuses[id]
		if status.State == "ready" && status.Revision == rule.Revision && attached[id] {
			summary.Ready++
		}
	}
	m.peering.mu.Unlock()
	view["sessions"] = summary
	if view["state"] == "ready" {
		if summary.Expected == 0 {
			view["state"] = "idle"
		} else if summary.Ready < summary.Expected {
			view["state"] = "degraded"
		}
	}
}
