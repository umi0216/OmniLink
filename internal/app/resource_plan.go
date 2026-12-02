package app

import (
	"errors"
	"slices"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
)

const executionFeature = "execution-capabilities-v1"
const accessFeature = "access-bindings-v1"

func legacyServicePlan(s model.Service, protocol string) (connectivity.CapabilityPlan, error) {
	d, err := model.NormalizeLegacyService("", "", s)
	if err != nil || !s.Enabled || s.Protocol != "" {
		return connectivity.CapabilityPlan{}, errors.New("service unavailable")
	}
	req, cap, err := connectivity.LegacyCapability(protocol)
	if err != nil {
		return connectivity.CapabilityPlan{}, err
	}
	// Compatibility encoding is a driver constraint, not a new service kind.
	encoding := "fixed-stream-v1"
	if d.Kind == "egress" {
		encoding = "target-stream-v1"
		if s.Kind == "network-exit" {
			encoding = "ipv4-packet-v2"
		}
	}
	if cap.Encoding != encoding {
		return connectivity.CapabilityPlan{}, errors.New("legacy executor cannot support this access")
	}
	return connectivity.Negotiate(req, []connectivity.ExecutionCapability{cap}, []connectivity.ExecutionCapability{cap}), nil
}
func serviceExecution(s model.Service, p PeerRule) (connectivity.CapabilityPlan, error) {
	if p.Access == nil {
		return legacyServicePlan(s, p.Protocol)
	}
	d, err := model.NormalizeLegacyService("", "", s)
	if err != nil {
		return connectivity.CapabilityPlan{}, err
	}
	_, plan, err := connectivity.PlanAccessForProfile(d, *p.Access, peerProfile(p))
	return plan, err
}

func normalizePeerAccess(p *PeerRule) error {
	if p.Access == nil {
		return nil
	}
	if p.Listen == "" {
		p.Listen = p.Access.Listen
	}
	if p.Access.Listen == "" {
		p.Access.Listen = p.Listen
	}
	if p.Access.Listen != p.Listen {
		return errors.New("access listener conflicts with legacy listener")
	}
	return nil
}

func (g *Gateway) declaredService(p PeerRule) (model.Service, bool) {
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	for _, s := range g.peering.catalog[p.Provider].Services {
		if s.ID == p.Service {
			return s, true
		}
	}
	return model.Service{}, false
}
func (g *Gateway) bindExecution(p *PeerRule) error {
	if (p.Protocol == "ip" || p.Protocol == "route") || p.Access != nil && (p.Access.Mode == "packet-listener" || p.Access.Mode == "mesh" || p.Access.Mode == "frame") {
		return errors.New("packet access requires published address-authorized resources")
	}
	p.Sources = nil
	p.FrameSources = nil
	p.FrameTargets = nil
	s, ok := g.declaredService(*p)
	if !ok {
		return errors.New("service unavailable")
	}
	if s.HTTP != nil {
		return errors.New("private HTTP requires authoritative resource grants")
	}
	plan, err := serviceExecution(s, *p)
	if err != nil {
		return err
	}
	if !g.config.ResourceContracts {
		if p.Access != nil {
			return errors.New("access bindings require resource_contracts")
		}
		return nil
	}
	// The client cannot submit its own grant ceiling or negotiated profile.
	p.ServicePolicy = &s
	p.Execution = nil
	g.peering.mu.Lock()
	provider, consumer := g.peering.catalog[p.Provider], g.peering.catalog[p.Consumer]
	both := hasFeature(provider, executionFeature) && hasFeature(consumer, executionFeature)
	g.peering.mu.Unlock()
	if !both {
		return errors.New("resource contracts require upgraded provider and consumer")
	}
	req, cap, _ := connectivity.LegacyCapability(p.Protocol)
	if p.Access != nil {
		if !hasFeature(provider, accessFeature) || !hasFeature(consumer, accessFeature) {
			return errors.New("access bindings require upgraded provider and consumer")
		}
		d, _ := model.NormalizeLegacyService("", "", s)
		p.Protocol, req, cap, err = connectivity.AccessCapability(d, *p.Access)
		if err != nil {
			return err
		}
	}
	compatible := func(offers []connectivity.ExecutionCapability) []connectivity.ExecutionCapability {
		out := []connectivity.ExecutionCapability{}
		for _, v := range offers {
			if v.Profile == cap.Profile && v.Version == cap.Version && v.Encoding == cap.Encoding && v.Input == cap.Input && v.Carrier == cap.Carrier && slices.Equal(v.Adapters, cap.Adapters) {
				out = append(out, v)
			}
		}
		return out
	}
	selected := connectivity.Negotiate(req, compatible(provider.ExecutionCapabilities), compatible(consumer.ExecutionCapabilities))
	if selected.Support == connectivity.Unsupported || model.Digest(selected) != model.Digest(plan) {
		return errors.New("no mutually supported execution plan")
	}
	p.Execution = &selected
	return nil
}
func executionDigest(network string, p PeerRule) string {
	if p.Execution == nil {
		return ""
	}
	if p.ResourceGrant != nil {
		legacy := p
		legacy.ResourceGrant = nil
		legacy.Binding = nil
		parts := []any{executionDigest(network, legacy), p.ResourceGrant, p.Binding}
		if p.Sources != nil {
			parts = append(parts, p.Sources)
			if p.Targets != nil {
				parts = append(parts, p.Targets)
			}
		}
		if p.FrameSources != nil {
			parts = append(parts, p.FrameSources, p.FrameTargets)
		}
		return model.Digest(parts)
	}
	if p.Access == nil {
		// Preserve v1 digest for legacy peers during a staged binary upgrade.
		return model.Digest(struct {
			Plan   string
			Policy *model.Service
		}{connectivity.PlanDigest(network, p.ID, p.Revision, p.Provider, p.Consumer, *p.Execution), p.ServicePolicy})
	}
	// Include the grant's target ceiling as well as its resource revision.
	return model.Digest(struct {
		Plan   string
		Policy *model.Service
		Access *model.AccessSpec
	}{connectivity.PlanDigest(network, p.ID, p.Revision, p.Provider, p.Consumer, *p.Execution), p.ServicePolicy, p.Access})
}
func validateExecution(p PeerRule) error {
	if p.Transit != nil {
		root, _, err := packetRouteRoot(p)
		if err != nil {
			return err
		}
		return validateExecutionBase(root)
	}
	if p.Access != nil && p.Access.PacketRoute != "" {
		return errors.New("packet route requires a compiled segment")
	}
	return validateExecutionBase(p)
}
func validateExecutionBase(p PeerRule) error {
	frameAccess := p.Protocol == "ethernet" || p.Access != nil && p.Access.Mode == "frame"
	if frameAccess {
		if p.ResourceGrant == nil || p.ResourceGrant.Schema != 3 || p.ServicePolicy == nil || p.ServicePolicy.Frame == nil {
			return errors.New("frame grant required")
		}
		if e := verifyFramePolicy(p.ResourceGrant.Ref.Network, p.Consumer, p.ResourceGrant.FrameSources, p.FrameSources); e != nil {
			return e
		}
		if e := verifyFramePolicy(p.ResourceGrant.Ref.Network, p.Provider, &p.ServicePolicy.Frame.Targets, p.FrameTargets); e != nil {
			return e
		}
		if p.FrameSources.Domain.Ref != p.FrameTargets.Domain.Ref || p.ResourceGrant.Limits.ByPayload[model.Frame] < 1 {
			return errors.New("frame domain or budget mismatch")
		}
	} else if p.FrameSources != nil || p.FrameTargets != nil {
		return errors.New("unexpected frame ownership")
	}

	packetAccess := (p.Protocol == "ip" || p.Protocol == "route") || p.Access != nil && (p.Access.Mode == "packet-listener" || p.Access.Mode == "mesh")
	if packetAccess {
		if p.ResourceGrant == nil || p.ResourceGrant.Schema != 2 || p.Sources == nil {
			return errors.New("packet v2 source authorization required")
		}
		expected, err := model.ResolveSources(p.ResourceGrant.Ref.Network, p.Consumer, p.ResourceGrant.Sources, p.Sources.Allocations)
		if err != nil || model.Digest(expected) != model.Digest(p.Sources) {
			return errors.New("invalid packet source policy")
		}
	} else if p.Sources != nil {
		return errors.New("unexpected packet source policy")
	}
	if p.ResourceGrant != nil || p.Binding != nil {
		if p.ResourceGrant == nil || p.Binding == nil || p.ServicePolicy == nil || p.Execution == nil {
			return errors.New("incomplete authoritative resource execution")
		}
		g := p.ResourceGrant
		def, err := publishedDefinition(g.Ref.Network, p.Provider, *p.ServicePolicy)
		if err != nil || def.Ref != g.Service || !g.Enabled || g.Provider != p.Provider || g.Consumer != p.Consumer || !validResourceRef(g.Ref) || !validResourceRef(*p.Binding) || p.Binding.Network != g.Ref.Network || !validGrantLimits(g.Limits) {
			return errors.New("invalid authoritative grant")
		}
		if def.Network != nil {
			if p.Targets == nil || p.Sources == nil || p.Targets.RoutingDomain != p.Sources.RoutingDomain {
				return errors.New("native target policy required")
			}
			target, err := model.ResolveSources(g.Ref.Network, p.Provider, &def.Network.Targets, p.Targets.Allocations)
			if err != nil || model.Digest(target) != model.Digest(p.Targets) {
				return errors.New("invalid native target policy")
			}
		} else if p.Targets != nil {
			return errors.New("unexpected native target policy")
		}
		if serviceFlowPolicy(def) != nil {
			c := p.Execution.Pipeline
			if c == nil || !serviceScopeWithin(def, g.Scope) || !includesStrings(g.Scope.Networks, c.Networks) || !includesStrings(g.Scope.Families, c.Families) || c.DomainTarget && !g.Scope.DomainTarget {
				return errors.New("execution exceeds authoritative scope")
			}
		}
	}

	if p.Execution == nil {
		if p.Access != nil {
			return errors.New("access binding lacks execution plan")
		}
		return nil
	}
	expected := connectivity.PlanLegacy(p.Protocol)
	if p.Access != nil {
		if p.ServicePolicy == nil || p.Access.Listen != p.Listen {
			return errors.New("access binding lacks policy or consistent listener")
		}
		d, err := model.NormalizeLegacyService("", "", *p.ServicePolicy)
		if err != nil {
			return err
		}
		protocol, plan, err := connectivity.PlanAccessForProfile(d, *p.Access, peerProfile(p))
		if err != nil {
			return err
		}
		if protocol != p.Protocol {
			return errors.New("access wire protocol mismatch")
		}
		expected = plan
	}
	if expected.Support == connectivity.Unsupported || model.Digest(expected) != model.Digest(p.Execution) {
		return errors.New("unsupported or altered execution plan")
	}
	return nil
}

// ResourceProjection exposes the general model without pretending that legacy
// local declarations have already been migrated into authoritative resources.
type resourceProjection struct {
	Service      model.ServiceDefinition     `json:"service"`
	Grant        model.AccessGrant           `json:"grant"`
	Binding      model.AccessBinding         `json:"binding"`
	Plan         connectivity.CapabilityPlan `json:"plan"`
	PlanRequired bool                        `json:"explicit_plan_required"`
}

func projectPeer(network string, p PeerRule, s model.Service) (resourceProjection, error) {
	if p.ServicePolicy != nil {
		s = *p.ServicePolicy
	}
	d, err := model.NormalizeLegacyService(network, p.Provider, s)
	if err != nil {
		return resourceProjection{}, err
	}
	access, err := model.LegacyAccess(p.Protocol, p.Listen)
	if p.Access != nil {
		access = *p.Access
		err = nil
	}
	if err != nil {
		return resourceProjection{}, err
	}
	ref := model.ResourceRef{Network: network, ID: p.ID, Revision: p.Revision}
	provenance := "legacy-unpinned"
	if p.ServicePolicy != nil {
		provenance = "legacy-policy-snapshot"
	}
	grant := model.AccessGrant{Schema: 1, Ref: ref, Service: d.Ref, Provider: p.Provider, Consumer: p.Consumer, Enabled: p.Enabled, Provenance: provenance}
	binding := model.AccessBinding{Schema: 1, Ref: ref, Grant: ref, Consumer: p.Consumer, Access: access, Profile: "omnilink-wireguard-v1", PathPolicy: p.Mode, Enabled: p.Enabled}
	if p.ResourceGrant != nil {
		if p.Binding == nil {
			return resourceProjection{}, errors.New("missing binding reference")
		}
		d, err = publishedDefinition(p.ResourceGrant.Ref.Network, p.Provider, s)
		if err != nil {
			return resourceProjection{}, err
		}
		grant = *p.ResourceGrant
		binding.Ref = *p.Binding
		binding.Grant = grant.Ref
	}
	plan, err := serviceExecution(s, p)
	return resourceProjection{Service: d, Grant: grant, Binding: binding, Plan: plan, PlanRequired: p.Execution != nil}, err
}

func peerProfile(p PeerRule) string {
	if p.Execution != nil && p.Execution.Pipeline != nil {
		return p.Execution.Pipeline.Profile
	}
	return connectivity.StreamWireGuardProfile
}
