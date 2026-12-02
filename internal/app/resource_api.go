package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"stunturn/internal/control"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/storage"
	"time"
)

const resourceVersion = 12

func (p *nodePlane) resourcePeerReady(ctx context.Context, id string, minimum ...int) error {
	if id == p.config.ID {
		return nil
	}
	resp, err := p.channel.Request(ctx, id, "GET", control.InternalPrefix+"ping", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var v struct {
		ResourceVersion int `json:"resource_version"`
	}
	if resp.StatusCode != 200 {
		return errors.New("resource peer unavailable")
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v); err != nil {
		return err
	}
	required := 1
	if len(minimum) > 0 {
		required = minimum[0]
	}
	if v.ResourceVersion < required || v.ResourceVersion > resourceVersion {
		return errors.New("all authority/coordination readers must be upgraded")
	}
	return nil
}
func (g *Gateway) activateResources(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Network string `json:"network"`
	}
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !g.config.ResourceContracts || !namePattern.MatchString(input.Network) {
		httpx.Error(w, 409, errors.New("resource_contracts and a valid network ID required"))
		return
	}
	if g.cluster != nil && (g.plane == nil || !g.plane.active) {
		httpx.Error(w, 409, errors.New("schema v2 control plane required"))
		return
	}
	if p := g.plane; p != nil {
		if input.Network != p.config.Network {
			httpx.Error(w, 409, errors.New("network identity mismatch"))
			return
		}

	}
	err := g.store.update(func(d *DiskState) error {
		if d.Resources != nil {
			if d.Resources.Network != input.Network {
				return errors.New("resource network already fixed")
			}
			return nil
		}
		// Backup precedes the irreversible format switch. It is a recovery aid,
		// never a shortcut for restoring Raft membership or rolling back policy.
		if err := storage.WriteJSON(g.store.path+".pre-resources.json", d); err != nil {
			return err
		}
		d.Resources = &resourceState{Schema: 1, Network: input.Network}
		audit(d, "resource.activate", input.Network)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}
func (g *Gateway) resourcesHTTP(w http.ResponseWriter, r *http.Request) {
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}
func (g *Gateway) resourceWrites() error {
	if !g.config.ResourceContracts || g.store.snapshot().Resources == nil {
		return errors.New("resource state not activated")
	}
	return nil
}

type publishRequest struct {
	ID      string        `json:"request_id"`
	Service model.Service `json:"service"`
}

func (g *Gateway) publishService(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("unknown node"))
		return
	}
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in publishRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || in.Service.ID == "" || !in.Service.Enabled || validateTCPService(in.Service) != nil {
		httpx.Error(w, 400, errors.New("valid persisted service and request ID required"))
		return
	}
	hash := model.Digest([]any{"publish", node.ID, in.Service})
	var ref model.ResourceRef
	err := g.store.update(func(d *DiskState) error {
		if !resourceNodeKnown(*d, node.ID) {
			return errors.New("node revoked")
		}
		s := d.Resources
		if s == nil {
			return errors.New("resource state missing")
		}
		if in.Service.Protocol != "" && s.Schema < 9 {
			return errors.New("activate datagram resources first")
		}
		if in.Service.HTTP != nil && s.Schema < 8 {
			return errors.New("activate private proxy resources first")
		}
		if len(in.Service.Families) > 0 && s.Schema < 3 {
			return errors.New("activate dual-stack resource schema first")
		}
		prior, done, err := s.receipt(in.ID, hash)
		if err != nil {
			return err
		}
		if done {
			ref = prior
			return nil
		}
		def, err := publishedDefinition(s.Network, node.ID, in.Service)
		if err != nil {
			return err
		}
		if def.Frame != nil {
			if _, e := s.frameTargetPolicy(def, true); e != nil {
				return e
			}
		}
		if def.Network != nil {
			if _, err := s.networkTargetPolicy(def, true); err != nil {
				return err
			}
		}
		ref = def.Ref
		if v, exists := s.service(ref); exists {
			if v.Definition.Owner != node.ID || v.Revoked {
				return errors.New("service version revoked or belongs to another node")
			}
		} else {
			if in.Service.HTTP != nil {
				for i, v := range s.Services {
					if v.Definition.Owner == node.ID && v.Local.ID == in.Service.ID {
						s.Services[i].Revoked = true
						for j := range s.Grants {
							if s.Grants[j].Service == v.Definition.Ref {
								s.Grants[j].Enabled = false
							}
						}
					}
				}
			}
			s.Services = append(s.Services, publishedService{Definition: def, Local: in.Service})
		}
		audit(d, "service.publish", node.ID+"/"+in.Service.ID)
		return s.remember(in.ID, hash, ref)
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, ref)
}
func resourceNodeKnown(d DiskState, id string) bool {
	for _, n := range d.Nodes {
		if n.ID == id {
			return true
		}
	}
	return false
}

type grantRequest struct {
	PacketPaths  [][]string                 `json:"packet_paths,omitempty"`
	Audience     string                     `json:"audience,omitempty"`
	FrameSources *model.FrameAuthorization  `json:"frame_sources,omitempty"`
	Sources      *model.SourceAuthorization `json:"sources,omitempty"`
	ID           string                     `json:"request_id"`
	Service      model.ResourceRef          `json:"service"`
	Consumer     string                     `json:"consumer"`
	Scope        *model.FlowScope           `json:"scope,omitempty"`
	Limits       model.ResourceLimits       `json:"limits"`
}

func defaultGrantLimits() model.ResourceLimits {
	return model.ResourceLimits{Sessions: 128, ByPayload: map[model.Payload]int{model.Stream: 128, model.Datagram: 64}}
}
func createResourceGrant(s *resourceState, in grantRequest) (model.AccessGrant, error) {
	v, ok := s.service(in.Service)
	if !ok || v.Revoked {
		return model.AccessGrant{}, errors.New("published service unavailable")
	}
	if in.Audience != "" && (in.Audience != "members" || in.Consumer != "*" || s.Schema < 8 || v.Definition.Kind != "private-http") || in.Audience == "" && in.Consumer == "*" {
		return model.AccessGrant{}, errors.New("invalid grant audience")
	}
	if len(in.PacketPaths) > 0 {
		if s.Schema < 12 || v.Definition.Network == nil {
			return model.AccessGrant{}, errors.New("packet paths require network service and schema 12")
		}
		if err := model.ValidatePacketPaths(in.PacketPaths, in.Consumer, v.Definition.Owner); err != nil {
			return model.AccessGrant{}, err
		}
	}
	limits := in.Limits
	if limits.Sessions == 0 && len(limits.ByPayload) == 0 {
		limits = defaultGrantLimits()
		if v.Definition.Frame != nil {
			limits = model.ResourceLimits{Sessions: 8, ByPayload: map[model.Payload]int{model.Frame: 8}}
		}
		if v.Definition.Network != nil {
			limits = model.ResourceLimits{Sessions: 8, ByPayload: map[model.Payload]int{model.Packet: 8}}
		}
	}
	if len(in.PacketPaths) > 0 && (limits.Sessions < 2 || limits.ByPayload[model.Packet] < 2) {
		return model.AccessGrant{}, errors.New("transit nodes require two packet session slots")
	}
	if !validGrantLimits(limits) {
		return model.AccessGrant{}, errors.New("invalid grant limits")
	}
	scope := in.Scope
	if policy := serviceFlowPolicy(v.Definition); policy != nil {
		if scope == nil {
			scope = &model.FlowScope{Networks: append([]string(nil), policy.Networks...), Families: append([]string(nil), policy.Families...), DomainTarget: v.Definition.Network == nil && v.Definition.Frame == nil}
		}
		if !serviceScopeWithin(v.Definition, scope) {
			return model.AccessGrant{}, errors.New("grant exceeds service capabilities")
		}
	} else if scope != nil {
		return model.AccessGrant{}, errors.New("port grants do not have an exit scope")
	}
	if v.Definition.Network != nil {
		if in.Sources == nil {
			return model.AccessGrant{}, errors.New("native network source authorization required")
		}
		if _, err := s.networkTargetPolicy(v.Definition, true); err != nil {
			return model.AccessGrant{}, err
		}
		if in.Sources.RoutingDomain != v.Definition.Network.Targets.RoutingDomain {
			return model.AccessGrant{}, errors.New("network domains differ")
		}
	}
	ref := model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "grant", in.ID), Revision: model.Digest(in)}
	schema := 1
	if v.Definition.Frame != nil {
		if in.FrameSources == nil || in.Sources != nil || in.FrameSources.Domain != v.Definition.Frame.Targets.Domain || limits.ByPayload[model.Frame] < 1 {
			return model.AccessGrant{}, errors.New("frame grant source and budget required")
		}
		if _, e := s.frameTargetPolicy(v.Definition, true); e != nil {
			return model.AccessGrant{}, e
		}
		if _, e := s.frameSources(in.Consumer, in.FrameSources, true); e != nil {
			return model.AccessGrant{}, e
		}
		schema = 3
	} else if in.FrameSources != nil {
		return model.AccessGrant{}, errors.New("unexpected frame grant")
	}

	if in.Sources != nil {
		if s.Schema < 2 || (v.Definition.Kind != "egress" && v.Definition.Kind != "network") {
			return model.AccessGrant{}, errors.New("source authorization requires address schema 2")
		}
		policy, err := model.ResolveSources(s.Network, in.Consumer, in.Sources, s.Addresses)
		if err != nil {
			return model.AccessGrant{}, err
		}
		if !policy.ExpiresAt.After(time.Now()) {
			return model.AccessGrant{}, errors.New("source ownership expired")
		}
		schema = 2
	}
	return model.AccessGrant{PacketPaths: in.PacketPaths, Audience: in.Audience, FrameSources: in.FrameSources, Sources: in.Sources, Schema: schema, Ref: ref, Service: in.Service, Provider: v.Definition.Owner, Consumer: in.Consumer, Enabled: true, Limits: limits, Scope: scope, Provenance: "published"}, nil
}
func (g *Gateway) grantResources(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in grantRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) {
		httpx.Error(w, 400, errors.New("request_id required"))
		return
	}
	var result model.AccessGrant
	hash := model.Digest([]any{"grant", in})
	err := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if !resourceNodeKnown(*d, in.Consumer) {
			return errors.New("consumer not enrolled")
		}
		ref, done, err := s.receipt(in.ID, hash)
		if err != nil {
			return err
		}
		if done {
			result, _ = s.grant(ref)
			return nil
		}
		result, err = createResourceGrant(s, in)
		if err != nil {
			return err
		}
		if !resourceNodeKnown(*d, result.Provider) {
			return errors.New("provider revoked")
		}
		for _, path := range result.PacketPaths {
			for _, node := range path {
				if !resourceNodeKnown(*d, node) {
					return errors.New("packet path participant not enrolled")
				}
			}
		}
		s.Grants = append(s.Grants, result)
		audit(d, "grant.create", result.Ref.ID)
		return s.remember(in.ID, hash, result.Ref)
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, result)
}
func (g *Gateway) revokeResourceGrant(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		for i := range d.Resources.Grants {
			if d.Resources.Grants[i].Ref.ID == r.PathValue("id") {
				d.Resources.Grants[i].Enabled = false
				audit(d, "grant.revoke", r.PathValue("id"))
				return nil
			}
		}
		return errors.New("grant missing")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (g *Gateway) revokePublishedService(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var ref model.ResourceRef
	if err := httpx.Decode(w, r, &ref); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		for i, v := range d.Resources.Services {
			if v.Definition.Ref == ref {
				d.Resources.Services[i].Revoked = true
				audit(d, "service.revoke", ref.ID)
				return nil
			}
		}
		return errors.New("service missing")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

// Called at the authoritative commit point while membershipMu is held. A
// coordinator's preflight is not enough: membership may change before commit.
func (p *nodePlane) resourceReadersReady(ctx context.Context, minimum ...int) error {
	if p.cluster != nil {
		members, _, err := p.cluster.Members()
		if err != nil {
			return err
		}
		for _, member := range members {
			if err = p.resourcePeerReady(ctx, member.ID, minimum...); err != nil {
				return err
			}
		}
	}
	for _, peer := range p.peers() {
		if peer.Has("controller") || peer.Has("coordinator") || peer.Has("gateway") || peer.Has("relay") {
			if err := p.resourcePeerReady(ctx, peer.ID, minimum...); err != nil {
				return err
			}
		}
	}
	return nil
}
