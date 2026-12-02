package app

import (
	"errors"
	"fmt"
	"net/http"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/transport/transit"
	"time"
)

const packetRoutesFeature = "authorized-packet-routes-v1"

// A segment is a projection of an end-to-end Grant and the consumer's Binding.
// It never rewrites source/target ownership to pretend a router owns them.
type packetRouteSegment struct {
	Binding      model.AccessBinding `json:"binding"`
	Index        int                 `json:"index"`
	RootRevision string              `json:"root_revision"`
}

func packetRouteRules(s *resourceState, b model.AccessBinding) ([]PeerRule, error) {
	root, err := resourceRule(s, b)
	if err != nil {
		return nil, err
	}
	if b.Access.PacketRoute == "" {
		return []PeerRule{root}, nil
	}
	path, err := model.PacketPath(*root.ResourceGrant, b.Access.PacketRoute)
	if err != nil {
		return nil, err
	}
	out := make([]PeerRule, 0, len(path)-1)
	for i := 0; i < len(path)-1; i++ {
		out = append(out, packetSegment(root, b, path, i))
	}
	return out, nil
}
func packetSegment(root PeerRule, b model.AccessBinding, path []string, index int) PeerRule {
	p := root
	p.Transit = &packetRouteSegment{Binding: b, Index: index, RootRevision: root.Revision}
	p.Consumer, p.Provider = path[index], path[index+1]
	p.ID = "route-" + model.Digest([]any{root.ID, b.Access.PacketRoute, index})[:48]
	p.Revision = model.Digest([]any{root.Revision, b.Access.PacketRoute, index})
	return p
}
func packetRouteRoot(p PeerRule) (PeerRule, []string, error) {
	if p.Transit == nil || p.ResourceGrant == nil || p.Binding == nil || p.Access == nil || p.Targets == nil || p.Sources == nil || p.Protocol != "route" || p.ServicePolicy == nil || p.ServicePolicy.Network == nil {
		return PeerRule{}, nil, errors.New("complete packet route contract required")
	}
	b := p.Transit.Binding
	if b.Consumer != p.ResourceGrant.Consumer || b.Grant != p.ResourceGrant.Ref || b.Ref != *p.Binding || model.Digest(b.Access) != model.Digest(p.Access) || validBindingShape(b) != nil || !b.Enabled || b.PathPolicy != p.Mode || p.Execution == nil || p.Execution.Pipeline == nil || b.Profile != p.Execution.Pipeline.Profile || !validDigest(p.Transit.RootRevision) {
		return PeerRule{}, nil, errors.New("packet route binding altered")
	}
	path, err := model.PacketPath(*p.ResourceGrant, b.Access.PacketRoute)
	if err != nil {
		return PeerRule{}, nil, err
	}
	i := p.Transit.Index
	if i < 0 || i >= len(path)-1 || p.Consumer != path[i] || p.Provider != path[i+1] {
		return PeerRule{}, nil, errors.New("packet route hop mismatch")
	}
	root := p
	root.Transit = nil
	root.Consumer = p.ResourceGrant.Consumer
	root.Provider = p.ResourceGrant.Provider
	root.ID = "binding-" + resourceRefID(b.Ref.Network, b.Consumer, b.Ref.ID)
	root.Revision = p.Transit.RootRevision
	expected := packetSegment(root, b, path, i)
	if expected.ID != p.ID || expected.Revision != p.Revision {
		return PeerRule{}, nil, fmt.Errorf("packet route revision mismatch")
	}
	return root, path, nil
}

// Verify against the authenticated authority projection before accepting a
// segment; receiving a plausible path from signaling is not authorization.
func (m *ClientManager) verifyPacketRoute(p PeerRule) error {
	if _, _, err := packetRouteRoot(p); err != nil {
		return err
	}
	if err := m.checkKnownResourceDenial(p); err != nil {
		return err
	}
	m.bindings.mu.Lock()
	view, valid := m.bindings.view, m.bindings.lease.Valid(time.Now())
	candidates, err := packetRouteRules(view, p.Transit.Binding)
	m.bindings.mu.Unlock()
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("packet route authority expired")
	}
	matched := false
	for _, candidate := range candidates {
		if model.Digest(candidate) == model.Digest(p) {
			matched = true
			break
		}
	}
	if !matched {
		return errors.New("packet route differs from authority")
	}
	root, path, err := packetRouteRoot(p)
	if err != nil {
		return err
	}
	node := m.snapshot().NodeID
	if node != p.Consumer && node != p.Provider {
		return errors.New("not a packet route participant")
	}
	n, err := m.meshRuntimeFor(p)
	if err != nil {
		return err
	}
	c := n.config()
	if !c.Enabled || c.Network != p.Sources.Network || c.Ownership.RoutingDomain != p.Sources.RoutingDomain {
		return errors.New("packet route domain disabled")
	}
	if node == path[0] {
		if err := nativeLocalScope(c, root, node); err != nil {
			return err
		}
		return m.checkLocalBinding(root)
	}
	if node == path[len(path)-1] {
		if err := nativeLocalScope(c, root, node); err != nil {
			return err
		}
		m.peering.mu.Lock()
		defer m.peering.mu.Unlock()
		for _, s := range m.peering.services {
			if s.Enabled && s.ID == root.Service && m.serviceEnabled(s) && model.Digest(s.Network) == model.Digest(root.ServicePolicy.Network) {
				return nil
			}
		}
		return errors.New("packet route destination service disabled")
	}
	if !c.Transit || !m.roles.Has("router") {
		return errors.New("packet transit not enabled locally")
	}
	return nil
}
func (m *ClientManager) packetRouteCurrent(p PeerRule) error {
	if err := m.verifyPacketRoute(p); err != nil {
		return err
	}
	m.peering.mu.Lock()
	defer m.peering.mu.Unlock()
	return m.peering.checkGrantLocked(p)
}
func packetRouteKey(p PeerRule) string {
	return model.Digest([]any{p.Transit.Binding.Ref, p.Transit.RootRevision, p.Transit.Binding.Access.PacketRoute})
}
func packetIntermediate(p PeerRule, node string) bool {
	return p.Transit != nil && p.ResourceGrant != nil && node != p.ResourceGrant.Consumer && node != p.ResourceGrant.Provider
}
func (n *nativeMesh) transitHub() *transit.Hub {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.transit == nil {
		n.transit = transit.New()
	}
	return n.transit
}

func (g *Gateway) activatePacketRoutes(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	e := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 12)
		audit(d, "packet.routes.activate", d.Resources.Network)
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

type packetRoutingDomain struct {
	Network string `json:"network"`
	Domain  string `json:"domain"`
}
type packetRoutingReport struct {
	Version int                   `json:"version"`
	Domains []packetRoutingDomain `json:"transit_domains"`
}

func packetTransitOffered(r peerReport, p PeerRule, node string) bool {
	if r.PacketRouting == nil || r.PacketRouting.Version != 1 {
		return false
	}
	if !packetIntermediate(p, node) {
		return true
	}
	for _, d := range r.PacketRouting.Domains {
		if d.Network == p.Sources.Network && d.Domain == p.Sources.RoutingDomain {
			return true
		}
	}
	return false
}
