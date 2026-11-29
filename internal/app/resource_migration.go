package app

import (
	"context"
	"errors"
	"net/http"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/storage"
	"time"
)

type migrationRequest struct {
	ID       string            `json:"request_id"`
	Rule     string            `json:"rule"`
	Revision string            `json:"revision"`
	Service  model.ResourceRef `json:"service"`
}

func migrationAccess(p PeerRule) (model.AccessSpec, error) {
	if p.Access != nil {
		return *p.Access, nil
	}
	a, err := model.LegacyAccess(p.Protocol, p.Listen)
	if err != nil {
		return a, err
	}
	switch a.Mode {
	case "proxy":
		a.Networks = []string{"tcp"}
		a.Families = []string{"ipv4", "ipv6"}
	case "packet-listener":
		a.Protocol = "ipv4"
		a.Networks = []string{"tcp", "udp"}
		a.Families = []string{"ipv4"}
		a.Adapters = []string{"ipv4-packet-over-stream-v2"}
	}
	return a, nil
}
func (g *Gateway) stageResourceMigration(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in migrationRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) {
		httpx.Error(w, 400, errors.New("request_id required"))
		return
	}
	hash := model.Digest(in)
	var result resourceMigration
	err := g.store.update(func(d *DiskState) error {
		s := d.Resources
		for _, m := range s.Migrations {
			if m.ID == in.ID {
				if m.Hash != hash {
					return errors.New("migration request_id reused")
				}
				result = m
				return nil
			}
			if m.LegacyID == in.Rule && m.State == "prepared" {
				return errors.New("legacy rule already has a pending migration")
			}
		}
		var old PeerRule
		for _, p := range d.PeerRules {
			if p.ID == in.Rule {
				old = p
			}
		}
		if old.ID == "" || old.Revision != in.Revision || !old.Enabled {
			return errors.New("legacy rule changed, disabled or missing")
		}
		v, ok := s.service(in.Service)
		if !ok || v.Revoked || v.Definition.Owner != old.Provider || v.Local.ID != old.Service {
			return errors.New("publish the matching provider service first")
		}
		if old.ServicePolicy != nil && model.Digest(old.ServicePolicy) != model.Digest(v.Local) {
			return errors.New("published policy differs from existing grant ceiling")
		}
		if !g.exported(old) {
			return errors.New("provider must confirm its current declaration before migration")
		}
		current, ok := g.declaredService(old)
		if !ok || model.Digest(current) != model.Digest(v.Local) {
			return errors.New("provider declaration changed after publication")
		}
		access, err := migrationAccess(old)
		if err != nil {
			return err
		}
		plan, err := serviceExecution(v.Local, old)
		if err != nil {
			return err
		}
		limits := defaultGrantLimits()
		if plan.Pipeline.Input == model.Stream {
			limits = model.ResourceLimits{Sessions: 32, ByPayload: map[model.Payload]int{model.Stream: 32}}
		}
		request := grantRequest{ID: in.ID, Service: in.Service, Consumer: old.Consumer, Limits: limits}
		if v.Definition.Exit != nil {
			c := plan.Pipeline
			request.Scope = &model.FlowScope{Networks: c.Networks, Families: c.Families, DomainTarget: c.DomainTarget}
		}
		grant, err := createResourceGrant(s, request)
		if err != nil {
			return err
		}
		grant.Provenance = "legacy-migration"
		b := model.AccessBinding{Schema: 1, Name: old.Name, Ref: model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "migration-binding", in.ID), Revision: model.Digest([]any{in, access})}, Grant: grant.Ref, Consumer: old.Consumer, Access: access, Profile: "omnilink-wireguard-v1", PathPolicy: old.Mode, Enabled: true}
		s.Grants = append(s.Grants, grant)
		if _, err := resourceRule(s, b); err != nil {
			return err
		}
		result = resourceMigration{ID: in.ID, Hash: hash, LegacyID: old.ID, LegacyRevision: old.Revision, Binding: b, State: "prepared"}
		s.Migrations = append(s.Migrations, result)
		audit(d, "resource.migration.prepare", in.ID)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, result)
}
func (g *Gateway) completeResourceMigration(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("unknown node"))
		return
	}
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var binding model.AccessBinding
	if err := httpx.Decode(w, r, &binding); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		if !resourceNodeKnown(*d, node.ID) {
			return errors.New("consumer revoked")
		}
		for i, m := range d.Resources.Migrations {
			if m.ID == r.PathValue("id") {
				if node.ID != m.Binding.Consumer || model.Digest(binding) != model.Digest(m.Binding) {
					return errors.New("migration binding acknowledgement mismatch")
				}
				if m.State == "complete" {
					return nil
				}
				if m.State != "prepared" {
					return errors.New("migration not prepared")
				}
				if _, err := resourceRule(d.Resources, binding); err != nil {
					return err
				}
				found := false
				for n, p := range d.PeerRules {
					if p.ID == m.LegacyID {
						if p.Revision != m.LegacyRevision {
							return errors.New("legacy rule changed during migration")
						}
						published, ok := d.Resources.service(bindingService(d.Resources, m.Binding))
						current, declared := g.declaredService(p)
						if !ok || published.Revoked || !g.exported(p) || !declared || model.Digest(current) != model.Digest(published.Local) {
							return errors.New("provider declaration changed or became unavailable before cutover")
						}

						d.PeerRules = append(d.PeerRules[:n], d.PeerRules[n+1:]...)
						found = true
						break
					}
				}
				if !found {
					return errors.New("legacy rule missing before cutover")
				}
				d.Resources.Migrations[i].State = "complete"
				audit(d, "resource.migration.complete", m.ID)
				return nil
			}
		}
		return errors.New("migration missing")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (g *Gateway) cancelResourceMigration(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		for i, m := range d.Resources.Migrations {
			if m.ID == r.PathValue("id") {
				if m.State == "complete" {
					return errors.New("completed migration cannot be rolled back by restoring legacy state")
				}
				d.Resources.Migrations[i].State = "cancelled"
				for j, g := range d.Resources.Grants {
					if g.Ref == m.Binding.Grant {
						d.Resources.Grants[j].Enabled = false
					}
				}
				return nil
			}
		}
		return errors.New("migration missing")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (m *ClientManager) importResourceBinding(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"migration_id"`
	}
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	identity := m.snapshot()
	s := m.bindings
	s.mu.Lock()
	if s.view == nil || !s.lease.Valid(time.Now()) {
		s.mu.Unlock()
		httpx.Error(w, 409, errors.New("fresh resource view required"))
		return
	}
	var migration resourceMigration
	for _, v := range s.view.Migrations {
		if v.ID == in.ID {
			migration = v
		}
	}
	if migration.ID == "" || migration.State != "prepared" || migration.Binding.Consumer != identity.NodeID {
		s.mu.Unlock()
		httpx.Error(w, 409, errors.New("pending migration not available"))
		return
	}
	next := s.disk
	b := migration.Binding
	if next.Consumer != "" && next.Consumer != identity.NodeID || next.Network != "" && next.Network != b.Ref.Network {
		s.mu.Unlock()
		httpx.Error(w, 409, errors.New("local binding store belongs to another identity"))
		return
	}
	found := false
	for _, v := range next.Bindings {
		if v.Ref.ID == b.Ref.ID {
			found = true
			if model.Digest(v) != model.Digest(b) {
				s.mu.Unlock()
				httpx.Error(w, 409, errors.New("existing binding differs"))
				return
			}
		} else if v.Enabled && b.Access.Listen != "" && v.Access.Listen == b.Access.Listen {
			s.mu.Unlock()
			httpx.Error(w, 409, errors.New("local port already bound"))
			return
		}
	}
	if !found {
		if len(next.Bindings) >= 16 {
			s.mu.Unlock()
			httpx.Error(w, 409, errors.New("binding limit"))
			return
		}
		next.Bindings = append(append([]model.AccessBinding(nil), next.Bindings...), b)
	}
	next.Schema = 1
	next.Network = b.Ref.Network
	next.Consumer = identity.NodeID
	if err := storage.WriteJSON(s.path, next); err != nil {
		s.mu.Unlock()
		httpx.Error(w, 500, err)
		return
	}
	s.disk = next
	s.mu.Unlock()
	// After this durable write, a crash or lost reply is resumed by registration.
	// Registration wakes below; its lifetime, not the HTTP request, owns retries.
	select {
	case m.peering.wake <- struct{}{}:
	default:
	}
	httpx.Reply(w, 200, map[string]any{"saved": true, "state": "pending-cutover", "binding": b})
}
func (m *ClientManager) resumeResourceMigrations(ctx context.Context) {
	s := m.bindings
	if s == nil || !s.migrationMu.TryLock() {
		return
	}
	defer s.migrationMu.Unlock()
	s.mu.Lock()
	var migrations []resourceMigration
	if s.view != nil && s.lease.Valid(time.Now()) {
		for _, v := range s.view.Migrations {
			if v.State == "prepared" {
				for _, b := range s.disk.Bindings {
					if model.Digest(b) == model.Digest(v.Binding) {
						migrations = append(migrations, v)
					}
				}
			}
		}
	}
	s.mu.Unlock()
	for _, v := range migrations {
		if ctx.Err() != nil {
			return
		}
		_, _ = m.resourceRequest(ctx, "POST", "/node-api/resources/migrations/"+v.ID+"/complete", v.Binding)
	}
}

func bindingService(s *resourceState, b model.AccessBinding) model.ResourceRef {
	g, _ := s.grant(b.Grant)
	return g.Service
}
