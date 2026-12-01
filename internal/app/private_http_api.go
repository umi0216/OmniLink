package app

import (
	"errors"
	"net/http"
	"slices"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/storage"
)

type privateAccessRequest struct {
	ID        string            `json:"request_id"`
	Service   model.ResourceRef `json:"service"`
	Mode      string            `json:"mode"`
	Consumers []string          `json:"consumers"`
	Limit     int               `json:"limit"`
}

func (g *Gateway) activatePrivateHTTP(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	e := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 8)
		audit(d, "private-http.activate", d.Resources.Network)
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

// The owner may replace access to its own private service; this is a single
// authority transaction, never a revoke-then-grant window across two writes.
func (g *Gateway) privateAccess(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("unknown node"))
		return
	}
	var in privateAccessRequest
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || (in.Mode != "selected" && in.Mode != "members") || len(in.Consumers) > 128 || in.Mode == "members" && len(in.Consumers) > 0 || in.Limit < 1 || in.Limit > 128 {
		httpx.Error(w, 400, errors.New("invalid private access policy"))
		return
	}
	slices.Sort(in.Consumers)
	if len(slices.Compact(append([]string(nil), in.Consumers...))) != len(in.Consumers) {
		httpx.Error(w, 400, errors.New("duplicate consumer"))
		return
	}
	hash := model.Digest([]any{"private-access", node.ID, in})
	e := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s == nil || s.Schema < 8 || !resourceNodeKnown(*d, node.ID) {
			return errors.New("private proxy resources unavailable")
		}
		service, ok := s.service(in.Service)
		if !ok || service.Revoked || service.Local.HTTP == nil || service.Definition.Owner != node.ID {
			return errors.New("private service ownership required")
		}
		if _, done, e := s.receipt(in.ID, hash); e != nil {
			return e
		} else if done {
			return nil
		}
		for _, id := range in.Consumers {
			if id == node.ID || !resourceNodeKnown(*d, id) {
				return errors.New("consumer not enrolled")
			}
		}
		consumers := in.Consumers
		audience := ""
		if in.Mode == "members" {
			consumers = []string{"*"}
			audience = "members"
		}
		// Saving an unchanged policy must not replace grants or tear down live
		// bindings. This also bounds history growth from repeated UI saves.
		limits := model.ResourceLimits{Sessions: in.Limit, ByPayload: map[model.Payload]int{model.Stream: in.Limit}}
		active := 0
		unchanged := true
		seen := map[string]bool{}
		for _, grant := range s.Grants {
			if grant.Service == in.Service && grant.Enabled {
				active++
				if seen[grant.Consumer] || grant.Audience != audience || !slices.Contains(consumers, grant.Consumer) || model.Digest(grant.Limits) != model.Digest(limits) {
					unchanged = false
				}
				seen[grant.Consumer] = true
			}
		}
		if unchanged && active == len(consumers) {
			return s.remember(in.ID, hash, in.Service)
		}
		for i := range s.Grants {
			if s.Grants[i].Service == in.Service {
				s.Grants[i].Enabled = false
			}
		}
		for _, id := range consumers {
			grant, e := createResourceGrant(s, grantRequest{ID: resourceRefID(s.Network, "private-grant", in.ID+"/"+id), Service: in.Service, Consumer: id, Audience: audience, Limits: model.ResourceLimits{Sessions: in.Limit, ByPayload: map[model.Payload]int{model.Stream: in.Limit}}})
			if e != nil {
				return e
			}
			s.Grants = append(s.Grants, grant)
		}
		audit(d, "private-http.access", node.ID+"/"+service.Local.ID+" "+in.Mode)
		return s.remember(in.ID, hash, in.Service)
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (m *ClientManager) privateAccessAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		data, e := m.resourceRequest(r.Context(), "GET", "/node-api/private-members", nil)
		if e != nil {
			httpx.Error(w, 409, e)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
		return
	}
	var in privateAccessRequest
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	data, e := m.resourceRequest(r.Context(), "POST", "/node-api/resources/private-access", in)
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}
func (g *Gateway) privateMembers(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("unknown node"))
		return
	}
	type member struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	nodes := []member{}
	d := g.store.snapshot()
	for _, n := range d.Nodes {
		if n.ID != node.ID && resourceNodeKnown(d, n.ID) {
			nodes = append(nodes, member{n.ID, n.Name})
		}
	}
	httpx.Reply(w, 200, nodes)
}

// Only the local administrator may edit the provider's declaration. Publishing
// the new revision and selecting its audience remain explicit UI operations.
func (m *ClientManager) updatePrivateService(w http.ResponseWriter, r *http.Request) {
	var s model.Service
	if e := httpx.Decode(w, r, &s); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	s.ID = r.PathValue("id")
	s.Target = model.PrivateHTTPTarget(s.ID)
	if s.Kind != "private-http" || validateTCPService(s) != nil || !m.serviceEnabled(s) {
		httpx.Error(w, 400, errors.New("invalid private service"))
		return
	}
	p := m.peering
	p.mu.Lock()
	defer p.mu.Unlock()
	next := append([]model.Service(nil), p.services...)
	found := false
	for i, old := range next {
		if old.ID == s.ID && old.HTTP != nil {
			next[i] = s
			found = true
		}
	}
	if !found {
		httpx.Error(w, 404, errors.New("private service missing"))
		return
	}
	if e := storage.WriteJSON(p.file, next); e != nil {
		httpx.Error(w, 500, e)
		return
	}
	p.services = next
	select {
	case p.wake <- struct{}{}:
	default:
	}
	httpx.Reply(w, 200, s)
}
