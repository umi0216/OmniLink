package app

import (
	"errors"
	"net/http"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
)

func (g *Gateway) activateAddressLifecycle(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 10)
		audit(d, "address.lifecycle.activate", d.Resources.Network)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

type addressRenewalRequest struct {
	ID               string            `json:"request_id"`
	Ref              model.ResourceRef `json:"ref"`
	ExpectedRenewals uint64            `json:"expected_renewals"`
	ExpectedExpiry   time.Time         `json:"expected_expiry"`
	ExpiresAt        time.Time         `json:"expires_at"`
}

// Renewal changes the lease, never the owner, generation, prefixes or grants.
// The compare-and-swap is evaluated inside the authoritative transaction. An
// expired/revoked allocation cannot be revived through this endpoint.
func (g *Gateway) renewAddress(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in addressRenewalRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || !validResourceRef(in.Ref) || in.Ref.ID != r.PathValue("id") || in.ExpectedExpiry.IsZero() || !in.ExpiresAt.After(in.ExpectedExpiry) {
		httpx.Error(w, 400, errors.New("request, allocation revision and extended expiry required"))
		return
	}
	hash := model.Digest([]any{"address.renew", in})
	var result model.AddressAllocation
	err := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 10 {
			return errors.New("activate address lifecycle schema 10 first")
		}
		ref, done, err := s.receipt(in.ID, hash)
		if err != nil {
			return err
		}
		if done {
			result, _ = s.address(ref)
			return nil
		}
		for i, a := range s.Addresses {
			if a.Ref != in.Ref {
				continue
			}
			if !a.Enabled || !a.ExpiresAt.After(time.Now()) || !resourceNodeKnown(*d, a.Owner) {
				return errors.New("only live ownership of an enrolled node can be renewed")
			}
			if a.Renewals != in.ExpectedRenewals || !a.ExpiresAt.Equal(in.ExpectedExpiry) || a.Renewals == ^uint64(0) {
				return errors.New("address lease changed; reload before renewing")
			}
			a.Renewals++
			a.ExpiresAt = in.ExpiresAt
			s.Addresses[i] = a
			result = a
			audit(d, "address.renew", a.Ref.ID)
			return s.remember(in.ID, hash, a.Ref)
		}
		return errors.New("address missing or ownership revision changed")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	// Session plans include the current source lease, so stale guards and helper
	// intents are replaced through the existing reconciliation path.
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, result)
}
