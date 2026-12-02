package app

import (
	"errors"
	"net/http"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/ipam"
	"stunturn/internal/model"
)

func (s *resourceState) pool(ref model.ResourceRef) (model.AddressPool, bool) {
	if s != nil {
		for _, p := range s.Pools {
			if p.Ref == ref {
				return p, true
			}
		}
	}
	return model.AddressPool{}, false
}
func (s *resourceState) validatePools() error {
	if len(s.Pools) > 64 || s.Schema < 4 && len(s.Pools) > 0 {
		return errors.New("address pools require schema 4; maximum 64 pools")
	}
	ids := map[string]bool{}
	domains := map[string][]model.SourceSet{}
	for _, p := range s.Pools {
		if p.Validate() != nil || !validResourceRef(p.Ref) || p.Ref.Network != s.Network || !namePattern.MatchString(p.RoutingDomain) || ids[p.Ref.ID] {
			return errors.New("invalid authoritative pool")
		}
		ids[p.Ref.ID] = true
		set, _ := model.ParseSourceSet(p.Prefixes)
		for _, other := range domains[p.RoutingDomain] {
			if set.Overlaps(other) {
				return errors.New("pool overlaps reserved space")
			}
		}
		domains[p.RoutingDomain] = append(domains[p.RoutingDomain], set)
	}
	return nil
}
func (s *resourceState) validatePooledAddress(a model.AddressAllocation, set model.SourceSet) error {
	if a.Pool != nil {
		p, ok := s.pool(*a.Pool)
		if s.Schema < 4 || !ok || p.RoutingDomain != a.RoutingDomain {
			return errors.New("allocation pool missing or wrong routing domain")
		}
		allowed, _ := model.ParseSourceSet(p.Prefixes)
		if !allowed.Contains(set) {
			return errors.New("allocation exceeds pool")
		}
	}
	for _, p := range s.Pools {
		if p.RoutingDomain != a.RoutingDomain {
			continue
		}
		reserved, _ := model.ParseSourceSet(p.Prefixes)
		if reserved.Overlaps(set) && (a.Pool == nil || *a.Pool != p.Ref) {
			return errors.New("pool space requires automatic allocation")
		}
	}
	return nil
}
func poolTransition(before, after *resourceState) error {
	for _, p := range before.Pools {
		next, ok := after.pool(p.Ref)
		if !ok || !p.Enabled && next.Enabled {
			return errors.New("pool removal or reactivation denied")
		}
		next.Enabled = p.Enabled
		if model.Digest(p) != model.Digest(next) {
			return errors.New("pool identity and scope are immutable")
		}
	}
	// Retained allocations survive disabling a pool, but cannot grow afterward.
	for _, a := range after.Addresses {
		if a.Pool == nil {
			continue
		}
		if _, old := before.address(a.Ref); old {
			continue
		}
		p, ok := after.pool(*a.Pool)
		if !ok || !p.Enabled {
			return errors.New("new allocation from disabled pool denied")
		}
	}
	return nil
}
func (g *Gateway) activateIPAM(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 4)
		audit(d, "ipam.activate", d.Resources.Network)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

type poolRequest struct {
	ID            string   `json:"request_id"`
	Name          string   `json:"name"`
	RoutingDomain string   `json:"routing_domain"`
	Prefixes      []string `json:"prefixes"`
}

func (g *Gateway) createPool(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in poolRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	set, err := model.ParseSourceSet(in.Prefixes)
	if err != nil || !dnsJobPattern.MatchString(in.ID) || !namePattern.MatchString(in.RoutingDomain) {
		httpx.Error(w, 400, errors.New("valid request ID, routing domain and prefixes required"))
		return
	}
	in.Prefixes = set.Prefixes()
	hash := model.Digest([]any{"pool.create", in})
	var result model.AddressPool
	err = g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 4 {
			return errors.New("activate IPAM schema 4 first")
		}
		ref, done, err := s.receipt(in.ID, hash)
		if err != nil {
			return err
		}
		if done {
			result, _ = s.pool(ref)
			return nil
		}
		result = model.AddressPool{Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "pool", in.ID), Revision: hash}, Name: in.Name, RoutingDomain: in.RoutingDomain, Prefixes: in.Prefixes, Enabled: true}
		s.Pools = append(s.Pools, result)
		if err := s.validatePools(); err != nil {
			return err
		}
		if err := s.validateAddresses(); err != nil {
			return err
		}
		audit(d, "pool.create", result.Ref.ID)
		return s.remember(in.ID, hash, result.Ref)
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, result)
}
func (g *Gateway) disablePool(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		for i, p := range d.Resources.Pools {
			if p.Ref.ID == r.PathValue("id") {
				d.Resources.Pools[i].Enabled = false
				audit(d, "pool.disable", p.Ref.ID)
				return nil
			}
		}
		return errors.New("pool missing")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

type automaticAddressRequest struct {
	ID            string            `json:"request_id"`
	Pool          model.ResourceRef `json:"pool"`
	Owner         string            `json:"owner"`
	Count         int               `json:"count"`
	PrefixLengths map[string]int    `json:"prefix_lengths,omitempty"`
	ExpiresAt     time.Time         `json:"expires_at"`
}

func (g *Gateway) automaticAddress(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in automaticAddressRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || !validResourceRef(in.Pool) || in.Count < 1 || in.Count > 16 {
		httpx.Error(w, 400, errors.New("valid request, pool and count 1–16 required"))
		return
	}
	hash := model.Digest([]any{"address.automatic", in})
	var result model.AddressAllocation
	err := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 4 {
			return errors.New("activate IPAM schema 4 first")
		}
		ref, done, err := s.receipt(in.ID, hash)
		if err != nil {
			return err
		}
		if done {
			result, _ = s.address(ref)
			return nil
		}
		if !resourceNodeKnown(*d, in.Owner) || !in.ExpiresAt.After(time.Now()) {
			return errors.New("known owner and future expiry required")
		}
		pool, ok := s.pool(in.Pool)
		if !ok {
			return errors.New("pool missing or revision changed")
		}
		var prefixes []string
		if len(in.PrefixLengths) != 0 {
			prefixes, err = ipam.Prefixes(pool, s.reservedAddresses(), in.Count, in.PrefixLengths)
		} else {
			prefixes, err = ipam.Hosts(pool, s.reservedAddresses(), in.Count)
		}
		if err != nil {
			return err
		}
		result = model.AddressAllocation{Pool: &pool.Ref, Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "address", in.ID), Revision: hash}, RoutingDomain: pool.RoutingDomain, Owner: in.Owner, Generation: 1, Prefixes: prefixes, ExpiresAt: in.ExpiresAt, Enabled: true}
		result.Generation, err = s.addressGeneration(result.RoutingDomain, result.Prefixes)
		if err != nil {
			return err
		}
		s.Addresses = append(s.Addresses, result)
		if err := s.validateAddresses(); err != nil {
			return err
		}
		audit(d, "address.automatic", result.Ref.ID)
		return s.remember(in.ID, hash, result.Ref)
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, result)
}
