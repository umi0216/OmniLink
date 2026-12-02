package app

import (
	"errors"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
)

// Kernel intent comes from authority and local configuration, not a transient
// connection assignment or worker lease. Packet sessions still independently
// check negotiated capabilities, the current assignment and its shorter lease.
func (m *ClientManager) meshPolicySnapshot(c meshConfig) ([]PeerRule, time.Time, error) {
	node, now := m.snapshot().NodeID, time.Now()
	m.peering.mu.Lock()
	local := append([]model.Service(nil), m.peering.services...)
	m.peering.mu.Unlock()
	s := m.bindings
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := validateMeshConfig(c, s.view, node, now); err != nil || s.lease.Remaining(now) <= 0 {
		return nil, time.Time{}, errors.New("Mesh 地址或授权已失效")
	}
	owned, _ := model.ResolveSources(c.Network, node, &c.Ownership, s.view.Addresses)
	until := now.Add(min(s.lease.Remaining(now), network.MaxGuardLease))
	if owned.ExpiresAt.Before(until) {
		until = owned.ExpiresAt
	}
	var rules []PeerRule
	appendBinding := func(b model.AccessBinding) {
		if !b.Enabled || b.Access.Mode != "mesh" {
			return
		}
		p, err := s.plan(b)
		if err != nil || p.Targets == nil || p.Targets.RoutingDomain != c.Ownership.RoutingDomain || nativeLocalScope(c, p, node) != nil {
			return
		}
		rules = append(rules, p)
	}
	// Consumer routes follow persistent local access intent. Changing the path
	// does not momentarily withdraw a still-authorized IP policy.
	for _, b := range s.disk.Bindings {
		if b.Consumer == node {
			appendBinding(b)
		}
	}
	// A provider prepares only its declared, authorized ingress/return scope.
	// This policy-only projection is neither persisted nor announced as a remote
	// Binding, and cannot negotiate a session on another node's behalf.
	for _, g := range s.view.Grants {
		if g.Provider != node || !g.Enabled || g.Scope == nil {
			continue
		}
		service, ok := s.view.service(g.Service)
		if !ok || service.Revoked || service.Definition.Network == nil {
			continue
		}
		declared := false
		for _, v := range local {
			if v.ID != service.Local.ID || !v.Enabled || !m.serviceEnabled(v) {
				continue
			}
			def, err := publishedDefinition(c.Network, node, v)
			if err == nil && def.Ref == service.Definition.Ref {
				declared = true
				break
			}
		}
		if !declared {
			continue
		}
		b := model.AccessBinding{Schema: 1, Ref: model.ResourceRef{Network: c.Network, ID: resourceRefID(c.Network, "mesh-kernel-policy", model.Digest(g.Ref)), Revision: model.Digest(g.Ref)}, Grant: g.Ref, Consumer: g.Consumer, Enabled: true, Profile: "omnilink-wireguard-v1", PathPolicy: "auto", Access: model.AccessSpec{PacketFeatures: []string{connectivity.EndpointICMPFeedback, connectivity.IPv6BoundedOptions}, Mode: "mesh", Protocol: "ip-native", Networks: g.Scope.Networks, Families: g.Scope.Families, Adapters: []string{connectivity.NativePacketAdapter}}}
		appendBinding(b)
	}
	return rules, until, nil
}
