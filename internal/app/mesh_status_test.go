package app

import (
	"stunturn/internal/mesh"
	"testing"
)

func TestMeshStatusRequiresCurrentReadySession(t *testing.T) {
	m := &ClientManager{peering: &peerClient{rules: map[string]PeerRule{"a": {ID: "a", Protocol: "route", Enabled: true, Revision: "new"}}, statuses: map[string]PeerStatus{"a": {State: "ready", Revision: "old"}}}}
	check := func(want string) {
		t.Helper()
		v := map[string]any{"state": "ready", "traffic": mesh.Metrics{Links: []mesh.LinkMetrics{{ID: "a"}}}}
		m.meshSessionState(v)
		if v["state"] != want {
			t.Fatalf("%+v", v)
		}
	}
	check("degraded")
	m.peering.statuses["a"] = PeerStatus{State: "ready", Revision: "new"}
	check("ready")
	m.peering.statuses["a"] = PeerStatus{State: "retrying", Revision: "new"}
	check("degraded")
	delete(m.peering.rules, "a")
	check("idle")
}
