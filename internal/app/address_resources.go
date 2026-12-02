package app

import (
	"errors"
	"net/http"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
)

func (s *resourceState) address(ref model.ResourceRef) (model.AddressAllocation, bool) {
	if s != nil {
		for _, a := range s.Addresses {
			if a.Ref == ref {
				return a, true
			}
		}
	}
	return model.AddressAllocation{}, false
}
func (s *resourceState) validateAddresses() error {
	if s.Schema == 1 && len(s.Addresses) > 0 || len(s.Addresses) > 256 {
		return errors.New("address resources require schema 2")
	}
	ids := map[string]bool{}
	compiled := map[string][]model.SourceSet{}
	prefixes := 0
	for _, a := range s.Addresses {
		if s.Schema < 10 && a.Renewals != 0 {
			return errors.New("address renewals require schema 10")
		}
		prefixes += len(a.Prefixes)
		if prefixes > 1024 {
			return errors.New("network address prefix limit reached")
		}
		if a.Validate() != nil || !validResourceRef(a.Ref) || a.Ref.Network != s.Network || !namePattern.MatchString(a.RoutingDomain) || ids[a.Ref.ID] {
			return errors.New("invalid address ownership")
		}
		ids[a.Ref.ID] = true
		set, _ := model.ParseSourceSet(a.Prefixes)
		if err := s.validatePooledAddress(a, set); err != nil {
			return err
		}
		// Only a committed barrier permits reuse. Old references remain retained.
		if s.addressReleased(a.Ref) {
			continue
		}
		minimum, err := s.addressGeneration(a.RoutingDomain, a.Prefixes)
		if err != nil || a.Generation < minimum {
			return errors.New("address generation precedes released ownership")
		}
		for _, other := range compiled[a.RoutingDomain] {
			if set.Overlaps(other) {
				return errors.New("address range already reserved")
			}
		}
		compiled[a.RoutingDomain] = append(compiled[a.RoutingDomain], set)
	}
	return nil
}
func addressTransition(before, after *resourceState) error {
	if before.Schema > after.Schema {
		return errors.New("address schema downgrade denied")
	}
	for _, a := range before.Addresses {
		b, ok := after.address(a.Ref)
		if !ok || !a.Enabled && b.Enabled {
			return errors.New("address removal or reactivation denied")
		}
		if a.Renewals != b.Renewals || !a.ExpiresAt.Equal(b.ExpiresAt) {
			if after.Schema < 10 || !a.Enabled || !b.Enabled || a.Renewals == ^uint64(0) || b.Renewals != a.Renewals+1 || !b.ExpiresAt.After(a.ExpiresAt) {
				return errors.New("invalid address lease renewal")
			}
			b.Renewals, b.ExpiresAt = a.Renewals, a.ExpiresAt
		}
		b.Enabled = a.Enabled
		if model.Digest(a) != model.Digest(b) {
			return errors.New("address ownership is immutable")
		}
	}
	return nil
}
func (g *Gateway) activateAddresses(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		if d.Resources.Schema < 2 {
			d.Resources.Schema = 2
		}
		audit(d, "address.activate", d.Resources.Network)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

type addressRequest struct {
	ID            string    `json:"request_id"`
	Owner         string    `json:"owner"`
	RoutingDomain string    `json:"routing_domain"`
	Prefixes      []string  `json:"prefixes"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func (g *Gateway) allocateAddress(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in addressRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || !namePattern.MatchString(in.RoutingDomain) {
		httpx.Error(w, 400, errors.New("request ID and routing domain required"))
		return
	}
	set, err := model.ParseSourceSet(in.Prefixes)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	in.Prefixes = set.Prefixes()
	hash := model.Digest([]any{"address.allocate", in})
	var result model.AddressAllocation
	err = g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 2 {
			return errors.New("activate address schema 2 first")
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
		result = model.AddressAllocation{Schema: 1, Ref: model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "address", in.ID), Revision: hash}, RoutingDomain: in.RoutingDomain, Owner: in.Owner, Generation: 1, Prefixes: in.Prefixes, ExpiresAt: in.ExpiresAt, Enabled: true}
		result.Generation, err = s.addressGeneration(result.RoutingDomain, result.Prefixes)
		if err != nil {
			return err
		}
		s.Addresses = append(s.Addresses, result)
		if err = s.validateAddresses(); err != nil {
			return err
		}
		audit(d, "address.allocate", result.Ref.ID)
		return s.remember(in.ID, hash, result.Ref)
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, result)
}
func (g *Gateway) revokeAddress(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		for i, a := range d.Resources.Addresses {
			if a.Ref.ID == r.PathValue("id") {
				d.Resources.Addresses[i].Enabled = false
				audit(d, "address.revoke", a.Ref.ID)
				return nil
			}
		}
		return errors.New("address missing")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

func (g *Gateway) activateDualStack(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 3)
		audit(d, "dualstack.activate", d.Resources.Network)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}
