package network

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"
)

// GuardSpec is an outbound IP policy for an owned TUN, not a general firewall
// editor. The application derives it from a current Grant and explicit routes.
// Return traffic additionally requires a matching conntrack reply.
type GuardSpec struct {
	Interface    string   `json:"interface"`
	Sources      []string `json:"sources"`
	Destinations []string `json:"destinations"`
	Networks     []string `json:"networks"`
	Ports        []uint16 `json:"ports,omitempty"`
}

const MaxGuardLease = 15 * time.Second

type GuardLease struct {
	TransactionRef
	Until time.Time `json:"until"`
}
type GuardDriver interface {
	RenewGuard(context.Context, Owner, string, Resource, time.Time) error
}

func ValidateGuard(s GuardSpec) error {
	if s.Interface == "" || len(s.Sources) == 0 || len(s.Sources) > 64 || len(s.Destinations) == 0 || len(s.Destinations) > 64 || len(s.Networks) == 0 || len(s.Networks) > 2 || len(s.Ports) > 256 {
		return errors.New("invalid kernel guard scope")
	}
	for _, list := range [][]string{s.Sources, s.Destinations} {
		seen := map[string]bool{}
		for _, text := range list {
			p, e := netip.ParsePrefix(text)
			if e != nil || p != p.Masked() || p.String() != text || p.Addr().Is4In6() || p.Bits() == 0 || seen[text] {
				return errors.New("kernel guard requires unique canonical non-default prefixes")
			}
			seen[text] = true
		}
	}
	for i, n := range s.Networks {
		if n != "tcp" && n != "udp" || slices.Contains(s.Networks[:i], n) {
			return errors.New("unsupported kernel guard protocol")
		}
	}
	for i, p := range s.Ports {
		if p == 0 || slices.Contains(s.Ports[:i], p) {
			return errors.New("invalid kernel guard port")
		}
	}
	return nil
}

// Renew never changes the immutable ACL. Expired/revoked authority cannot be
// inferred from a live interface; only the authenticated local policy agent can
// request this bounded renewal. A zero deadline explicitly revokes permission.
func (m *Transactions) Renew(ctx context.Context, req GuardLease) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return err
	}
	t := m.state.Entries[ownerKey(req.Owner)]
	if t == nil || t.Token != req.Transaction || (t.Phase != "pending" && t.Phase != "confirmed") || t.Error != "" {
		return errors.New("guard transaction unavailable")
	}
	d, ok := m.driver.(GuardDriver)
	if !ok {
		return errors.New("kernel guard unavailable")
	}
	now := m.now()
	if !req.Until.IsZero() && (!req.Until.After(now) || req.Until.After(now.Add(MaxGuardLease))) {
		return errors.New("guard lease outside permitted lifetime")
	}
	// Convert once to a monotonic local deadline before potentially slow kernel checks.
	until := req.Until
	if !until.IsZero() {
		until = now.Add(until.Sub(now))
	}
	if t.Phase == "pending" && !m.now().Before(t.Deadline) {
		return errors.New("network confirmation expired")
	}
	for _, r := range t.Request.Resources {
		if err := m.driver.Verify(ctx, req.Owner, t.Token, r); err != nil {
			return err
		}
	}
	found := false
	for _, r := range t.Request.Resources {
		if r.Kind != Firewall {
			continue
		}
		found = true
		if err := d.RenewGuard(ctx, req.Owner, t.Token, r, until); err != nil {
			return err
		}
	}
	if !found {
		return errors.New("transaction has no kernel guard")
	}
	return nil
}

func GuardResources(resources []Resource) bool {
	for _, r := range resources {
		if r.Kind == Firewall {
			return true
		}
	}
	return false
}
func DecodeGuard(r Resource) (GuardSpec, error) {
	var s GuardSpec
	err := json.Unmarshal(r.Spec, &s)
	return s, err
}
