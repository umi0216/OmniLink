package app

import (
	"net/http"
	"sort"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/mesh"
	"stunturn/internal/model"
	"stunturn/internal/transport/frame"
)

// Topology is an authorization-scoped, local observation, not a LAN inventory.
// No discovery probe, authority write, or remote API request occurs here.
type topologyNode struct {
	ID    string `json:"id"`
	Local bool   `json:"local"`
}
type topologyService struct {
	Domain   *model.ResourceRef `json:"domain,omitempty"`
	MACs     []string           `json:"macs,omitempty"`
	Ref      model.ResourceRef  `json:"ref"`
	Owner    string             `json:"owner"`
	Name     string             `json:"name"`
	Kind     string             `json:"kind"`
	Prefixes []string           `json:"prefixes,omitempty"`
}
type topologySession struct {
	FrameTraffic *frame.LinkMetrics `json:"frame_traffic,omitempty"`
	Binding      model.ResourceRef  `json:"binding"`
	State        string             `json:"state"`
	Code         string             `json:"code"`
	Updated      *time.Time         `json:"updated,omitempty"`
	Path         *connectivity.Path `json:"path,omitempty"`
	Traffic      *mesh.LinkMetrics  `json:"traffic,omitempty"`
}
type topologyEdge struct {
	Grant    model.ResourceRef `json:"grant"`
	Service  model.ResourceRef `json:"service"`
	Consumer string            `json:"consumer"`
	Provider string            `json:"provider"`
	Sessions []topologySession `json:"sessions"`
}
type topologyView struct {
	Observer       string            `json:"observer"`
	ObservedAt     time.Time         `json:"observed_at"`
	AuthorityValid bool              `json:"authority_valid"`
	ValidUntil     time.Time         `json:"valid_until"`
	Nodes          []topologyNode    `json:"nodes"`
	Services       []topologyService `json:"services"`
	Edges          []topologyEdge    `json:"edges"`
}
type topologyObservation struct {
	rule   PeerRule
	status PeerStatus
	valid  bool
}

func (m *ClientManager) topologyRead(now time.Time) topologyView {
	node := m.snapshot().NodeID
	out := topologyView{Observer: node, ObservedAt: now, Nodes: []topologyNode{}, Services: []topologyService{}, Edges: []topologyEdge{}}
	if node != "" {
		out.Nodes = append(out.Nodes, topologyNode{ID: node, Local: true})
	}
	observations := []topologyObservation{}
	m.peering.mu.Lock()
	for id, rule := range m.peering.rules {
		if rule.Enabled && rule.ResourceGrant != nil && rule.Binding != nil && (rule.Consumer == node || rule.Provider == node) {
			observations = append(observations, topologyObservation{rule: rule, status: m.peering.statuses[id], valid: m.peering.checkGrantLocked(rule) == nil})
		}
	}
	m.peering.mu.Unlock()
	counters := map[string]mesh.LinkMetrics{}
	if m.native != nil {
		m.native.mu.Lock()
		if m.native.router != nil {
			for _, c := range m.native.router.Metrics().Links {
				counters[c.ID] = c
			}
		}
		m.native.mu.Unlock()
	}
	frameCounters := map[string]frame.LinkMetrics{}
	if m.frames != nil {
		m.frames.mu.Lock()
		for _, sw := range m.frames.switches {
			for _, c := range sw.Metrics() {
				frameCounters[c.ID] = c
			}
		}
		m.frames.mu.Unlock()
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	state := m.bindings.view
	out.ValidUntil = m.bindings.until
	out.AuthorityValid = state != nil && m.bindings.disk.Consumer == node && m.bindings.lease.Valid(now)
	if !out.AuthorityValid {
		return out
	}
	nodes := map[string]bool{node: true}
	visible := map[model.ResourceRef]bool{}
	for _, g := range state.Grants {
		if !g.Enabled || g.Ref.Network != state.Network || (g.Consumer != node && g.Provider != node) {
			continue
		}
		s, ok := state.service(g.Service)
		if !ok || s.Revoked || !s.Definition.Enabled || s.Definition.Owner != g.Provider {
			continue
		}
		if g.Sources != nil {
			p, err := model.ResolveSources(state.Network, g.Consumer, g.Sources, state.Addresses)
			if err != nil || !p.ExpiresAt.After(now) {
				continue
			}
		}
		if s.Definition.Network != nil {
			p, err := model.ResolveSources(state.Network, g.Provider, &s.Definition.Network.Targets, state.Addresses)
			if err != nil || !p.ExpiresAt.After(now) {
				continue
			}
		}
		if g.FrameSources != nil {
			if _, e := state.frameSources(g.Consumer, g.FrameSources, true); e != nil {
				continue
			}
		}
		if s.Definition.Frame != nil {
			if _, e := state.frameTargetPolicy(s.Definition, true); e != nil {
				continue
			}
		}
		edge := topologyEdge{Grant: g.Ref, Service: g.Service, Consumer: g.Consumer, Provider: g.Provider, Sessions: []topologySession{}}
		for _, o := range observations {
			rule, status := o.rule, o.status
			if rule.ResourceGrant.Ref != g.Ref || rule.ResourceGrant.Service != g.Service || rule.Consumer != g.Consumer || rule.Provider != g.Provider {
				continue
			}
			session := topologySession{Binding: *rule.Binding, State: "unknown", Code: "observation_unavailable"}
			if node == g.Consumer {
				matched := false
				for _, b := range m.bindings.disk.Bindings {
					if b.Ref == *rule.Binding && b.Enabled && b.Grant == g.Ref {
						derived, err := resourceRule(state, b)
						matched = err == nil && derived.Revision == rule.Revision
						break
					}
				}
				if !matched {
					continue
				}
			}
			if o.valid && status.Rule == rule.ID && status.Revision == rule.Revision && !status.Updated.IsZero() && !status.Updated.After(now.Add(5*time.Second)) && now.Sub(status.Updated) <= 15*time.Second {
				updated := status.Updated
				session.Updated = &updated
				switch status.State {
				case "ready", "connecting", "retrying":
					session.State = status.State
					session.Code = status.State
				}
				if session.State == "ready" {
					if status.Path != nil {
						p := *status.Path
						session.Path = &p
					}
					if c, ok := counters[rule.ID]; ok {
						session.Traffic = &c
					} else if rule.Protocol == "ethernet" {
						if c, ok := frameCounters[rule.ID]; ok {
							session.FrameTraffic = &c
						} else {
							session.State = "unknown"
							session.Code = "frame_endpoint_absent"
							session.Path = nil
						}
					} else if rule.Protocol == "route" {
						session.State = "unknown"
						session.Code = "packet_endpoint_absent"
						session.Path = nil
					}
				}
			} else if !o.valid {
				session.Code = "session_authorization_expired"
			} else if status.Rule == rule.ID && status.Revision == rule.Revision {
				session.Code = "observation_stale"
			}
			edge.Sessions = append(edge.Sessions, session)
		}
		sort.Slice(edge.Sessions, func(i, j int) bool { return edge.Sessions[i].Binding.ID < edge.Sessions[j].Binding.ID })
		out.Edges = append(out.Edges, edge)
		visible[g.Service] = true
		nodes[g.Consumer] = true
		nodes[g.Provider] = true
	}
	for _, s := range state.Services {
		d := s.Definition
		if s.Revoked || !d.Enabled || d.Ref.Network != state.Network || !(d.Owner == node || visible[d.Ref]) {
			continue
		}
		v := topologyService{Ref: d.Ref, Owner: d.Owner, Name: d.Name, Kind: d.Kind}
		if d.Network != nil {
			p, err := model.ResolveSources(state.Network, d.Owner, &d.Network.Targets, state.Addresses)
			if err != nil || !p.ExpiresAt.After(now) {
				continue
			}
			v.Prefixes = append([]string(nil), p.Prefixes...)
		}
		if d.Frame != nil {
			p, e := state.frameTargetPolicy(d, true)
			if e != nil {
				continue
			}
			v.Domain = &p.Domain.Ref
			for _, source := range p.Sources {
				v.MACs = append(v.MACs, source.Allocation.MAC)
				v.Prefixes = append(v.Prefixes, source.IPs.Prefixes...)
			}
		}
		out.Services = append(out.Services, v)
	}
	for id := range nodes {
		if id != "" && id != node {
			out.Nodes = append(out.Nodes, topologyNode{ID: id})
		}
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].ID < out.Nodes[j].ID })
	sort.Slice(out.Services, func(i, j int) bool { return out.Services[i].Ref.ID < out.Services[j].Ref.ID })
	sort.Slice(out.Edges, func(i, j int) bool { return out.Edges[i].Grant.ID < out.Edges[j].Grant.ID })
	return out
}
func (m *ClientManager) topologyAPI(w http.ResponseWriter, r *http.Request) {
	httpx.Reply(w, 200, m.topologyRead(time.Now()))
}
