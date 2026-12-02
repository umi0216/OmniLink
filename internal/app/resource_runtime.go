package app

import (
	"errors"
	"slices"
	"sort"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"time"
)

func publishedDefinition(network, owner string, s model.Service) (model.ServiceDefinition, error) {
	d, err := model.NormalizeLegacyService(network, owner, s)
	d.Ref.ID = resourceRefID(network, "service", owner+"\x00"+s.ID)
	return d, err
}
func resourceRule(state *resourceState, b model.AccessBinding) (PeerRule, error) {
	var p PeerRule
	if state == nil {
		return p, errors.New("resource state absent")
	}
	grant, ok := state.grant(b.Grant)
	if !ok || !grant.Enabled {
		return p, errors.New("grant missing or revoked")
	}
	if b.Access.PacketRoute != "" {
		if state.Schema < 12 {
			return p, errors.New("packet route schema unavailable")
		}
		if _, err := model.PacketPath(grant, b.Access.PacketRoute); err != nil {
			return p, err
		}
	}
	service, ok := state.service(grant.Service)
	if !ok || service.Revoked {
		return p, errors.New("service missing or revoked")
	}
	if err := model.ValidateResourceLinks(service.Definition, grant, b); err != nil {
		return p, err
	}
	if err := validBindingShape(b); err != nil {
		return p, err
	}
	p = PeerRule{ID: "binding-" + resourceRefID(state.Network, b.Consumer, b.Ref.ID), Name: b.Name, Provider: grant.Provider, Consumer: grant.Consumer, Service: service.Local.ID, Listen: b.Access.Listen, Mode: b.PathPolicy, Enabled: true, ServicePolicy: &service.Local, ResourceGrant: &grant, Binding: &b.Ref}
	if p.Name == "" {
		p.Name = service.Definition.Name
	}
	if model.FixedStreamKind(service.Definition.Kind) && service.Local.Protocol != "udp" {
		if b.Access.Mode != "port" || b.Access.Protocol != "tcp" || b.Access.NetworkPlan != "" || len(b.Access.Adapters) != 0 || len(b.Access.Networks) != 0 || len(b.Access.Families) != 0 {
			return p, errors.New("unsupported fixed-port access")
		}
		p.Protocol = "tcp"
		plan := connectivity.PlanLegacy("tcp")
		if b.Profile != connectivity.StreamWireGuardProfile {
			_, selected, err := connectivity.PlanAccessForProfile(service.Definition, b.Access, b.Profile)
			if err != nil {
				return p, err
			}
			plan = selected
			p.Access = &b.Access
		}
		p.Execution = &plan
	} else {
		wire, plan, err := connectivity.PlanAccessForProfile(service.Definition, b.Access, b.Profile)
		if err != nil {
			return p, err
		}
		c := plan.Pipeline
		if service.Definition.Kind != "port" && (grant.Scope == nil || !includesStrings(grant.Scope.Networks, c.Networks) || !includesStrings(grant.Scope.Families, c.Families) || c.DomainTarget && !grant.Scope.DomainTarget) {
			return p, errors.New("access exceeds grant scope")
		}
		p.Protocol = wire
		p.Access = &b.Access
		p.Execution = &plan
	}
	if p.Execution.Pipeline.Input == model.Frame {
		source, e := state.frameSources(grant.Consumer, grant.FrameSources, true)
		if e != nil {
			return p, e
		}
		target, e := state.frameTargetPolicy(service.Definition, true)
		if e != nil {
			return p, e
		}
		if source.Domain.Ref != target.Domain.Ref || grant.Limits.ByPayload[model.Frame] < 1 {
			return p, errors.New("frame segment or budget mismatch")
		}
		p.FrameSources, p.FrameTargets = &source, &target
	}
	if p.Execution.Pipeline.Input == model.Packet {
		sources, err := model.ResolveSources(state.Network, grant.Consumer, grant.Sources, state.Addresses)
		if err != nil {
			return p, err
		}
		if !sources.ExpiresAt.After(time.Now()) {
			return p, errors.New("source ownership expired")
		}
		set, _ := model.ParseSourceSet(sources.Prefixes)
		if !includesStrings(p.Execution.Pipeline.Families, set.Families()) || !includesStrings(set.Families(), p.Execution.Pipeline.Families) {
			return p, errors.New("packet source authorization must match requested address families")
		}
		p.Sources = &sources
	}
	if service.Definition.Network != nil {
		target, err := model.ResolveSources(state.Network, grant.Provider, &service.Definition.Network.Targets, state.Addresses)
		if err != nil || !target.ExpiresAt.After(time.Now()) {
			return p, errors.New("target ownership unavailable")
		}
		if p.Sources == nil || p.Sources.RoutingDomain != target.RoutingDomain {
			return p, errors.New("source and target routing domains differ")
		}
		p.Targets = &target
		if grant.Limits.ByPayload[model.Packet] < 1 {
			return p, errors.New("native network requires packet budget")
		}
	}
	for _, network := range p.Execution.Pipeline.Networks {
		if p.Targets != nil || p.FrameTargets != nil {
			continue
		}
		payload := model.Stream
		if network == "udp" {
			payload = model.Datagram
		}
		if grant.Limits.ByPayload[payload] < 1 {
			return p, errors.New("grant has no budget for selected payload")
		}
	}
	revision := []any{grant, b, service.Definition.Ref}
	if p.Sources != nil {
		revision = append(revision, p.Sources)
		if p.Targets != nil {
			revision = append(revision, p.Targets)
		}
	}
	if p.FrameSources != nil {
		revision = append(revision, p.FrameSources, p.FrameTargets)
	}
	p.Revision = model.Digest(revision)
	if err := validatePeerRule(p, []EnrolledNode{{ID: p.Provider}, {ID: p.Consumer}}); err != nil {
		return p, err
	}
	return p, nil
}
func includesStrings(have, want []string) bool {
	for _, v := range want {
		if !slices.Contains(have, v) {
			return false
		}
	}
	return true
}
func (g *Gateway) runtimePeerRules() []PeerRule {
	d := g.store.snapshot()
	out := append([]PeerRule(nil), d.PeerRules...)
	if d.Resources == nil {
		return out
	}
	g.peering.mu.Lock()
	reports := map[string]peerReport{}
	for id, r := range g.peering.catalog {
		reports[id] = r
	}
	g.peering.mu.Unlock()
	for id, r := range reports {
		if !hasFeature(r, resourceFeature) || !resourceNodeKnown(d, id) {
			continue
		}
		view := resourceViewFor(d.Resources, id)
		bindings := append([]model.AccessBinding(nil), r.Bindings...)
		sort.Slice(bindings, func(i, j int) bool { return bindings[i].Ref.ID < bindings[j].Ref.ID })
		for _, b := range bindings {
			if b.Consumer != id || !b.Enabled {
				continue
			}
			waiting := false
			for _, m := range d.Resources.Migrations {
				if m.Binding.Grant == b.Grant && m.State != "complete" {
					waiting = true
				}
			}
			if waiting {
				continue
			}
			p, err := resourceRule(view, b)
			if err != nil || !resourceNodeKnown(d, p.Provider) {
				continue
			}
			provider, ok := reports[p.Provider]
			if !ok || !hasFeature(provider, resourceFeature) || p.ServicePolicy.HTTP != nil && (!hasFeature(provider, privateHTTPFeature) || !hasFeature(r, privateHTTPFeature)) {
				continue
			}
			compatible := func(report peerReport) bool {
				if p.Execution == nil || p.Execution.Pipeline == nil {
					return false
				}
				want := p.Execution.Pipeline
				req := connectivity.Requirement{Features: want.Features, AddressMode: want.AddressMode, SourcePolicy: want.SourcePolicy, Input: want.Input, Networks: want.Networks, Families: want.Families, DomainTarget: want.DomainTarget, AllowedAdapters: want.Adapters}
				for _, c := range report.ExecutionCapabilities {
					if c.Encoding != want.Encoding || c.Profile != want.Profile || c.Input != want.Input {
						continue
					}
					plan := connectivity.Negotiate(req, []connectivity.ExecutionCapability{c}, []connectivity.ExecutionCapability{*want})
					if model.Digest(plan) == model.Digest(p.Execution) {
						return true
					}
				}
				return false
			}
			if !compatible(provider) || !compatible(r) {
				continue
			}
			collision := false
			for _, existing := range out {
				if existing.Enabled && existing.Consumer == p.Consumer && peerListenersOverlap(existing, p) {
					collision = true
				}
			}
			if !collision {
				segments, err := packetRouteRules(view, b)
				if err != nil || len(out)+len(segments) > 4096 {
					continue
				}
				admitted := true
				if b.Access.PacketRoute != "" {
					_, path, err := packetRouteRoot(segments[0])
					if err != nil {
						continue
					}
					for _, hop := range path {
						report, ok := reports[hop]
						if !ok || !resourceNodeKnown(d, hop) || !packetTransitOffered(report, segments[0], hop) || !compatible(report) {
							admitted = false
							break
						}
					}
				}
				if admitted {
					out = append(out, segments...)
				}
			}
		}
	}
	return out
}
func (g *Gateway) reconcileResourcePairs() {
	rules := g.runtimePeerRules()
	current := map[string]PeerRule{}
	for _, p := range rules {
		current[p.ID] = p
	}
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	for id, pair := range g.peering.pairs {
		p, ok := current[id]
		if !ok || !p.Enabled || p.Revision != pair.rule.Revision {
			pair.close()
		}
	}
}

// Resource views are cached authorization, not a write-back copy of the control state.
// resourceViewFor is only called for a trusted identity. Admission and current
// membership are checked by the caller before projecting any member audience.
func resourceViewFor(s *resourceState, node string) *resourceState {
	if s == nil {
		return nil
	}
	out := &resourceState{Schema: s.Schema, Network: s.Network}
	if s.Schema >= 8 {
		out.ViewFor = node
	}
	tlsRefs := map[string]bool{}
	tlsOwned := map[string]bool{}
	for _, a := range s.TLSAssets {
		if a.Owner == node {
			tlsRefs[a.Ref.ID] = true
			tlsOwned[a.Ref.ID] = true
		}
	}
	for _, g := range s.TLSGrants {
		if g.Consumer == node || tlsOwned[g.Asset.ID] {
			out.TLSGrants = append(out.TLSGrants, g)
			tlsRefs[g.Asset.ID] = true
		}
	}
	for _, a := range s.TLSAssets {
		if tlsRefs[a.Ref.ID] {
			out.TLSAssets = append(out.TLSAssets, a)
		}
	}
	refs := map[model.ResourceRef]bool{}
	for _, g := range s.Grants {
		if g.Audience == "members" && g.Consumer == "*" && node != "" && g.Provider != node {
			g.Consumer = node
		}
		if model.PacketParticipant(g, node) {
			out.Grants = append(out.Grants, g)
			refs[g.Service] = true
		}
	}
	for _, v := range s.Services {
		if v.Definition.Owner == node || refs[v.Definition.Ref] {
			out.Services = append(out.Services, v)
		}
	}
	for _, m := range s.Migrations {
		if m.Binding.Consumer == node {
			out.Migrations = append(out.Migrations, m)
		}
	}
	addressRefs := map[model.ResourceRef]bool{}
	for _, v := range s.AddressReleases {
		for _, p := range v.Participants {
			if p.Node == node {
				out.AddressReleases = append(out.AddressReleases, v)
				addressRefs[v.Allocation] = true
				break
			}
		}
	}
	for _, g := range out.Grants {
		if g.Sources != nil {
			for _, ref := range g.Sources.Allocations {
				addressRefs[ref] = true
			}
		}
	}
	for _, service := range out.Services {
		if service.Definition.Network != nil {
			for _, ref := range service.Definition.Network.Targets.Allocations {
				addressRefs[ref] = true
			}
		}
	}
	macRefs := map[model.ResourceRef]bool{}
	for _, g := range out.Grants {
		if g.FrameSources != nil {
			for _, ref := range g.FrameSources.Allocations {
				macRefs[ref] = true
			}
		}
	}
	for _, sv := range out.Services {
		if sv.Definition.Frame != nil {
			for _, ref := range sv.Definition.Frame.Targets.Allocations {
				macRefs[ref] = true
			}
		}
	}
	domainRefs := map[model.ResourceRef]bool{}
	for _, a := range s.MACs {
		if a.Owner == node || macRefs[a.Ref] {
			out.MACs = append(out.MACs, a)
			domainRefs[a.Domain] = true
			for _, ref := range a.IPs.Allocations {
				addressRefs[ref] = true
			}
		}
	}
	for _, d := range s.BridgeDomains {
		if domainRefs[d.Ref] {
			out.BridgeDomains = append(out.BridgeDomains, d)
		}
	}
	for _, a := range s.Addresses {
		if a.Owner == node || addressRefs[a.Ref] {
			out.Addresses = append(out.Addresses, a)
		}
	}
	poolRefs := map[model.ResourceRef]bool{}
	for _, a := range out.Addresses {
		if a.Pool != nil {
			poolRefs[*a.Pool] = true
		}
	}
	for _, p := range s.Pools {
		if poolRefs[p.Ref] {
			out.Pools = append(out.Pools, p)
		}
	}
	return out
}

func peerListenersOverlap(a, b PeerRule) bool {
	x, y := model.AccessSpec{Listen: a.Listen}, model.AccessSpec{Listen: b.Listen}
	if a.Access != nil {
		x = *a.Access
	}
	if b.Access != nil {
		y = *b.Access
	}
	return model.AccessListenersOverlap(x, y)
}
