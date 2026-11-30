package app

import (
	"errors"
	"net/http"
	"slices"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"time"
)

func (s *resourceState) bridgeDomain(ref model.ResourceRef) (model.BridgeDomain, bool) {
	if s != nil {
		for _, d := range s.BridgeDomains {
			if d.Ref == ref {
				return d, true
			}
		}
	}
	return model.BridgeDomain{}, false
}
func (s *resourceState) macAllocation(ref model.ResourceRef) (model.MACAllocation, bool) {
	if s != nil {
		for _, a := range s.MACs {
			if a.Ref == ref {
				return a, true
			}
		}
	}
	return model.MACAllocation{}, false
}
func (s *resourceState) validateFrames() error {
	if s.Schema < 6 && (len(s.BridgeDomains) > 0 || len(s.MACs) > 0) || len(s.BridgeDomains) > 64 || len(s.MACs) > 256 {
		return errors.New("frame resources require schema 6 and bounded allocation")
	}
	ids := map[string]bool{}
	vnis := map[uint32]bool{}
	domains := map[string]bool{}
	for _, d := range s.BridgeDomains {
		if d.Validate() != nil || !validResourceRef(d.Ref) || d.Ref.Network != s.Network || !namePattern.MatchString(d.RoutingDomain) || ids[d.Ref.ID] || vnis[d.VNI] || domains[d.RoutingDomain] {
			return errors.New("bridge identity, VNI or routing domain already reserved")
		}
		ids[d.Ref.ID] = true
		vnis[d.VNI] = true
		domains[d.RoutingDomain] = true
	}
	// Structural validation retains revoked dependencies so revocation can be
	// committed without rewriting immutable child resources or losing tombstones.
	structural := slices.Clone(s.Addresses)
	for i := range structural {
		structural[i].Enabled = true
	}
	macs := map[model.ResourceRef]map[string]bool{}
	ips := map[model.ResourceRef][]model.SourceSet{}
	ids = map[string]bool{}
	for _, a := range s.MACs {
		d, ok := s.bridgeDomain(a.Domain)
		if !ok || a.Validate() != nil || !validResourceRef(a.Ref) || a.Ref.Network != s.Network || ids[a.Ref.ID] || a.IPs.RoutingDomain != d.RoutingDomain {
			return errors.New("invalid MAC ownership")
		}
		policy, e := model.ResolveSources(s.Network, a.Owner, &a.IPs, structural)
		if e != nil || a.ExpiresAt.After(policy.ExpiresAt) {
			return errors.New("MAC allocation exceeds IP ownership lifetime or scope")
		}
		set, _ := model.ParseSourceSet(policy.Prefixes)
		if macs[d.Ref] == nil {
			macs[d.Ref] = map[string]bool{}
		}
		if macs[d.Ref][a.MAC] {
			return errors.New("MAC already reserved")
		}
		for _, other := range ips[d.Ref] {
			if set.Overlaps(other) {
				return errors.New("IP already assigned to another MAC")
			}
		}
		ips[d.Ref] = append(ips[d.Ref], set)
		macs[d.Ref][a.MAC] = true
		ids[a.Ref.ID] = true
	}
	return nil
}
func frameTransition(before, after *resourceState) error {
	for _, d := range before.BridgeDomains {
		next, ok := after.bridgeDomain(d.Ref)
		if !ok || !d.Enabled && next.Enabled {
			return errors.New("bridge domain removal or reactivation denied")
		}
		next.Enabled = d.Enabled
		if model.Digest(d) != model.Digest(next) {
			return errors.New("bridge domain identity is immutable")
		}
	}
	for _, a := range before.MACs {
		next, ok := after.macAllocation(a.Ref)
		if !ok || !a.Enabled && next.Enabled {
			return errors.New("MAC removal or reactivation denied")
		}
		next.Enabled = a.Enabled
		if model.Digest(a) != model.Digest(next) {
			return errors.New("MAC ownership is immutable")
		}
	}
	for _, a := range after.MACs {
		if _, old := before.macAllocation(a.Ref); old {
			continue
		}
		d, ok := after.bridgeDomain(a.Domain)
		if !ok || !d.Enabled {
			return errors.New("new MAC allocation requires active domain")
		}
		if _, e := model.ResolveSources(after.Network, a.Owner, &a.IPs, after.Addresses); e != nil {
			return e
		}
	}
	return nil
}
func (g *Gateway) activateFrames(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	e := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 6)
		audit(d, "frame.activate", d.Resources.Network)
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

type bridgeDomainRequest struct {
	ID            string `json:"request_id"`
	Name          string `json:"name"`
	RoutingDomain string `json:"routing_domain"`
	VNI           uint32 `json:"vni"`
}

func (g *Gateway) createBridgeDomain(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	var in bridgeDomainRequest
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) {
		httpx.Error(w, 400, errors.New("request ID required"))
		return
	}
	hash := model.Digest([]any{"frame.domain", in})
	var result model.BridgeDomain
	e := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 6 {
			return errors.New("activate frame resources first")
		}
		ref, done, e := s.receipt(in.ID, hash)
		if e != nil {
			return e
		}
		if done {
			result, _ = s.bridgeDomain(ref)
			return nil
		}
		result = model.BridgeDomain{Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "bridge", in.ID), Revision: hash}, Name: in.Name, RoutingDomain: in.RoutingDomain, VNI: in.VNI, MTU: 1280, Enabled: true}
		s.BridgeDomains = append(s.BridgeDomains, result)
		if e = s.validateFrames(); e != nil {
			return e
		}
		audit(d, "frame.domain", result.Ref.ID)
		return s.remember(in.ID, hash, result.Ref)
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, result)
}

type macRequest struct {
	ID        string                    `json:"request_id"`
	Domain    model.ResourceRef         `json:"domain"`
	Owner     string                    `json:"owner"`
	MAC       string                    `json:"mac"`
	IPs       model.SourceAuthorization `json:"ips"`
	ExpiresAt time.Time                 `json:"expires_at"`
}

func (g *Gateway) allocateMAC(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	var in macRequest
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) {
		httpx.Error(w, 400, errors.New("request ID required"))
		return
	}
	hash := model.Digest([]any{"frame.mac", in})
	var result model.MACAllocation
	e := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 6 {
			return errors.New("activate frame resources first")
		}
		ref, done, e := s.receipt(in.ID, hash)
		if e != nil {
			return e
		}
		if done {
			result, _ = s.macAllocation(ref)
			return nil
		}
		domain, ok := s.bridgeDomain(in.Domain)
		if !ok || !domain.Enabled || !resourceNodeKnown(*d, in.Owner) || !in.ExpiresAt.After(time.Now()) {
			return errors.New("active domain, known owner and future expiry required")
		}
		if _, e = model.ResolveSources(s.Network, in.Owner, &in.IPs, s.Addresses); e != nil {
			return e
		}
		result = model.MACAllocation{Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "mac", in.ID), Revision: hash}, Domain: in.Domain, Owner: in.Owner, MAC: in.MAC, IPs: in.IPs, ExpiresAt: in.ExpiresAt, Enabled: true}
		s.MACs = append(s.MACs, result)
		if e = s.validateFrames(); e != nil {
			return e
		}
		audit(d, "frame.mac", result.Ref.ID)
		return s.remember(in.ID, hash, result.Ref)
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, result)
}
func (g *Gateway) revokeFrameResource(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	e := g.store.update(func(d *DiskState) error {
		switch r.PathValue("kind") {
		case "domains":
			for i, a := range d.Resources.BridgeDomains {
				if a.Ref.ID == r.PathValue("id") {
					d.Resources.BridgeDomains[i].Enabled = false
					audit(d, "frame.domain.revoke", a.Ref.ID)
					return nil
				}
			}
		case "macs":
			for i, a := range d.Resources.MACs {
				if a.Ref.ID == r.PathValue("id") {
					d.Resources.MACs[i].Enabled = false
					audit(d, "frame.mac.revoke", a.Ref.ID)
					return nil
				}
			}
		}
		return errors.New("frame resource missing")
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

func (s *resourceState) frameSources(owner string, auth *model.FrameAuthorization, live bool) (model.FrameSourcePolicy, error) {
	if s.Schema < 6 {
		return model.FrameSourcePolicy{}, errors.New("frame resources require schema 6")
	}
	domains, macs, addresses := s.BridgeDomains, s.MACs, s.Addresses
	if !live {
		domains = slices.Clone(domains)
		macs = slices.Clone(macs)
		addresses = slices.Clone(addresses)
		for i := range domains {
			domains[i].Enabled = true
		}
		for i := range macs {
			macs[i].Enabled = true
		}
		for i := range addresses {
			addresses[i].Enabled = true
		}
	}
	p, e := model.ResolveFrameSources(s.Network, owner, auth, domains, macs, addresses)
	if e == nil && live && !p.ExpiresAt.After(time.Now()) {
		e = errors.New("frame ownership expired")
	}
	return p, e
}
func (s *resourceState) frameTargetPolicy(def model.ServiceDefinition, live bool) (model.FrameSourcePolicy, error) {
	if def.Kind != "frame" || def.Frame == nil || def.Frame.Validate() != nil {
		return model.FrameSourcePolicy{}, errors.New("frame target policy missing")
	}
	return s.frameSources(def.Owner, &def.Frame.Targets, live)
}

// Rebuild compiled ownership from immutable referenced records. This validates
// the session description; live authority is checked again at each frame.
func verifyFramePolicy(network, owner string, auth *model.FrameAuthorization, p *model.FrameSourcePolicy) error {
	if p == nil {
		return errors.New("compiled frame policy missing")
	}
	macs := make([]model.MACAllocation, 0, len(p.Sources))
	addresses := map[model.ResourceRef]model.AddressAllocation{}
	for _, src := range p.Sources {
		macs = append(macs, src.Allocation)
		for _, a := range src.IPs.Allocations {
			if old, ok := addresses[a.Ref]; ok && model.Digest(old) != model.Digest(a) {
				return errors.New("conflicting frame address reference")
			}
			addresses[a.Ref] = a
		}
	}
	all := make([]model.AddressAllocation, 0, len(addresses))
	for _, a := range addresses {
		all = append(all, a)
	}
	expected, e := model.ResolveFrameSources(network, owner, auth, []model.BridgeDomain{p.Domain}, macs, all)
	if e != nil || model.Digest(expected) != model.Digest(p) {
		return errors.New("invalid compiled frame ownership")
	}
	return nil
}
