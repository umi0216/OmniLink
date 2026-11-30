package app

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
)

func topologyFixture(t *testing.T) (*ClientManager, *resourceState, PeerRule, time.Time) {
	t.Helper()
	m := managerFixture(t)
	s, b := resourceFixture(t)
	now := time.Now()
	m.identity.NodeID = b.Consumer
	m.bindings.disk.Consumer = b.Consumer
	m.bindings.disk.Network = b.Ref.Network
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(s, now.Add(time.Minute))
	r, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	m.peering.rules[r.ID] = r
	m.peering.statuses[r.ID] = PeerStatus{Rule: r.ID, Revision: r.Revision, State: "ready", Updated: now, Path: &connectivity.Path{Kind: "relay", Carrier: "https", ConnectedAt: now}}
	return m, s, r, now
}
func TestTopologyAuthorizedLocalViewAndObservationFreshness(t *testing.T) {
	m, s, r, now := topologyFixture(t)
	foreign := s.Grants[0]
	foreign.Ref.ID = "foreign-grant"
	foreign.Consumer = "unrelated-consumer"
	foreign.Provider = "unrelated-provider"
	s.Grants = append(s.Grants, foreign)
	hidden := s.Services[0]
	hidden.Definition.Ref.ID = "hidden"
	hidden.Definition.Owner = "hidden-owner"
	hidden.Definition.Name = "hidden-service"
	s.Services = append(s.Services, hidden)
	v := m.topologyRead(now)
	if !v.AuthorityValid || len(v.Nodes) != 2 || len(v.Edges) != 1 || len(v.Services) != 1 || len(v.Edges[0].Sessions) != 1 || v.Edges[0].Sessions[0].State != "ready" || v.Edges[0].Sessions[0].Path == nil {
		t.Fatalf("%+v", v)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "hidden") || strings.Contains(string(raw), "unrelated") {
		t.Fatal("unrelated resource disclosed")
	}
	if v.Edges[0].Sessions[0].Traffic != nil {
		t.Fatal("invented packet counters")
	}
	for _, updated := range []time.Time{now.Add(-16 * time.Second), now.Add(time.Minute), {}} {
		p := m.peering.statuses[r.ID]
		p.Updated = updated
		m.peering.statuses[r.ID] = p
		session := m.topologyRead(now).Edges[0].Sessions[0]
		if session.State != "unknown" || session.Path != nil || session.Traffic != nil {
			t.Fatal("stale observation presented as live", session)
		}
	}
	p := m.peering.statuses[r.ID]
	p.Updated = now
	p.Revision = "old"
	m.peering.statuses[r.ID] = p
	if m.topologyRead(now).Edges[0].Sessions[0].Path != nil {
		t.Fatal("old revision path exposed")
	}
}
func TestTopologyRevocationExpiryAndIdentityWithdrawRemoteView(t *testing.T) {
	tests := []struct {
		name   string
		change func(*ClientManager, *resourceState)
	}{
		{"revoked", func(m *ClientManager, s *resourceState) { s.Grants[0].Enabled = false }},
		{"withdrawn service", func(m *ClientManager, s *resourceState) { s.Services[0].Revoked = true }},
		{"expired cache", func(m *ClientManager, s *resourceState) { m.bindings.lease.Revoke() }},
		{"identity changed", func(m *ClientManager, s *resourceState) { m.identity.NodeID = "replacement" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, s, _, now := topologyFixture(t)
			tt.change(m, s)
			v := m.topologyRead(now)
			if len(v.Nodes) != 1 || len(v.Edges) != 0 || len(v.Services) != 0 {
				t.Fatalf("withdrawn authority visible: %+v", v)
			}
		})
	}
}
func TestTopologyBindingRevisionAndAuthenticatedReadOnlyEndpoint(t *testing.T) {
	m, _, _, now := topologyFixture(t)
	if r := call(m.Handler(), "GET", "/api/topology", nil, nil); r.Code != 401 {
		t.Fatal(r.Code)
	}
	auth := clientLogin(t, m)
	if r := call(m.Handler(), "GET", "/api/topology", nil, auth); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	before := model.Digest(m.bindings.disk)
	if r := call(m.Handler(), "POST", "/api/topology", nil, auth); r.Code != 405 {
		t.Fatal("mutable topology endpoint", r.Code)
	}
	if model.Digest(m.bindings.disk) != before {
		t.Fatal("read changed state")
	}
	m.bindings.disk.Bindings[0].Ref.Revision = "replacement"
	v := m.topologyRead(now)
	if len(v.Edges) != 1 || len(v.Edges[0].Sessions) != 0 {
		t.Fatal("old binding observation attached to new binding")
	}
}

func TestTopologyProviderRequiresAttachedPacketEndpointAndOnlyDeclaredTargets(t *testing.T) {
	m := managerFixture(t)
	state, b := nativeFixture(t, "topology-network")
	rule, err := resourceRule(state, b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.identity.NodeID = rule.Provider
	m.bindings.disk.Consumer = rule.Provider
	m.bindings.disk.Network = state.Network
	m.acceptResourceView(state, now.Add(time.Minute))
	m.peering.rules[rule.ID] = rule
	m.peering.statuses[rule.ID] = PeerStatus{Rule: rule.ID, Revision: rule.Revision, State: "ready", Updated: now, Path: &connectivity.Path{Kind: "direct"}}
	v := m.topologyRead(now)
	if len(v.Edges) != 1 || v.Edges[0].Provider != v.Observer || len(v.Edges[0].Sessions) != 1 {
		t.Fatalf("provider direction missing: %+v", v)
	}
	session := v.Edges[0].Sessions[0]
	if session.State != "unknown" || session.Code != "packet_endpoint_absent" || session.Path != nil || session.Traffic != nil {
		t.Fatal("packet session presented without endpoint", session)
	}
	if len(v.Services) != 1 || model.Digest(v.Services[0].Prefixes) != model.Digest(rule.Targets.Prefixes) {
		t.Fatal("invented or expanded declared subnet", v.Services)
	}
	for i := range state.Addresses {
		if state.Addresses[i].Owner == rule.Consumer {
			state.Addresses[i].Enabled = false
		}
	}
	v = m.topologyRead(now)
	if len(v.Edges) != 0 || len(v.Nodes) != 1 {
		t.Fatal("revoked address ownership still connects remote node")
	}
}
