package network

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"time"
)

// GuardSpec is a directional IP policy for an owned TUN, not a general firewall
// editor. The application derives it from a current Grant and explicit routes.
// Return traffic additionally requires a matching conntrack reply.
type GuardSpec struct {
	IPv6Options   bool         `json:"ipv6_options,omitempty"`
	ErrorFeedback bool         `json:"error_feedback,omitempty"`
	Frame         *FrameGate   `json:"frame,omitempty"`
	Capture       *CaptureSpec `json:"capture,omitempty"`
	PublicOnly    bool         `json:"public_only,omitempty"`
	PostDNAT      bool         `json:"post_dnat,omitempty"`
	Forwarding    *bool        `json:"forwarding,omitempty"`
	Policies      []GuardSpec  `json:"policies,omitempty"`
	Direction     string       `json:"direction,omitempty"`
	Interface     string       `json:"interface"`
	Sources       []string     `json:"sources"`
	Destinations  []string     `json:"destinations"`
	Networks      []string     `json:"networks"`
	Ports         []uint16     `json:"ports,omitempty"`
}

const MaxGuardLease = 15 * time.Second

type GuardLease struct {
	TransactionRef
	Until time.Time `json:"until"`
}
type GuardDriver interface {
	RenewGuard(context.Context, Owner, string, Resource, time.Time) error
}

func GuardPolicies(s GuardSpec) []GuardSpec {
	if len(s.Policies) == 0 {
		return []GuardSpec{s}
	}
	out := append([]GuardSpec(nil), s.Policies...)
	for i := range out {
		out[i].Interface = s.Interface
	}
	return out
}
func ValidateGuard(s GuardSpec) error {
	if (s.ErrorFeedback || s.IPv6Options) && (s.Capture != nil || s.PublicOnly || s.Frame != nil) {
		return errors.New("error feedback requires a source-preserving Mesh scope")
	}
	if s.Frame != nil {
		return validateFrameGate(s)
	}
	if len(s.Policies) > 0 {
		if s.IPv6Options || s.ErrorFeedback || s.Capture != nil || s.PublicOnly || s.Interface == "" || len(s.Policies) > 64 || s.Direction != "" || len(s.Sources)+len(s.Destinations)+len(s.Networks)+len(s.Ports) != 0 {
			return errors.New("invalid aggregate guard")
		}
		for _, p := range s.Policies {
			if p.Frame != nil || p.Capture != nil || p.Interface != "" || p.Forwarding != nil || p.PostDNAT || len(p.Policies) > 0 {
				return errors.New("nested kernel policy denied")
			}
			p.Interface = s.Interface
			if err := ValidateGuard(p); err != nil {
				return err
			}
		}
		return nil
	}

	if s.Direction != "" && s.Direction != "consumer" && s.Direction != "provider" {
		return errors.New("unsupported kernel guard direction")
	}
	if s.Interface == "" || len(s.Sources) == 0 || len(s.Sources) > 64 || len(s.Destinations) == 0 || len(s.Destinations) > 64 || len(s.Networks) == 0 || len(s.Networks) > 3 || len(s.Ports) > 256 {
		return errors.New("invalid kernel guard scope")
	}
	if s.Capture != nil {
		if err := validateCapturePeers(s.Capture); err != nil {
			return err
		}
		if s.Capture.Scope != "" && s.Capture.Scope != "sources" {
			return errors.New("unsupported capture scope")
		}
		if s.Capture.Scope == "sources" {
			if s.Capture.UID != nil || len(s.Capture.Bypass) > 0 || len(s.Capture.Sources) == 0 || len(s.Capture.Sources) > 16 || !prefixesCover(s.Sources, s.Capture.Sources) {
				return errors.New("source capture must remain within authorized sources")
			}
			seen := map[string]bool{}
			for _, text := range s.Capture.Sources {
				p, e := netip.ParsePrefix(text)
				if e != nil || p.Bits() != p.Addr().BitLen() || p.String() != text || p.Addr().Is4In6() || seen[text] {
					return errors.New("source capture requires unique host addresses")
				}
				seen[text] = true
			}
		} else if len(s.Capture.Sources) > 0 {
			return errors.New("sources require source capture scope")
		}
		if s.Direction != "" && s.Direction != "consumer" || s.Forwarding != nil && *s.Forwarding || len(s.Capture.Bypass) > 32 {
			return errors.New("invalid local capture guard")
		}
		seen := map[string]bool{}
		for _, text := range s.Capture.Bypass {
			p, err := netip.ParsePrefix(text)
			if err != nil || p != p.Masked() || p.String() != text || p.Bits() == 0 || p.Addr().Is4In6() || seen[text] {
				return errors.New("invalid capture bypass")
			}
			seen[text] = true
		}
	}
	for i, list := range [][]string{s.Sources, s.Destinations} {
		seen := map[string]bool{}
		for _, text := range list {
			p, e := netip.ParsePrefix(text)
			if e != nil || p != p.Masked() || p.String() != text || p.Addr().Is4In6() || p.Bits() == 0 && (i == 0 || s.Capture == nil) || seen[text] {
				return errors.New("kernel guard requires unique canonical non-default prefixes")
			}
			seen[text] = true
		}
	}
	for i, n := range s.Networks {
		if n != "tcp" && n != "udp" && n != "icmp" || slices.Contains(s.Networks[:i], n) {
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
	if d, ok := m.driver.(interface {
		CheckRenewal(context.Context, Request) error
	}); ok && !until.IsZero() {
		if err := d.CheckRenewal(ctx, t.Request); err != nil {
			return err
		}
	}
	for _, r := range t.Request.Resources {
		if err := m.driver.Verify(ctx, req.Owner, t.Token, r); err != nil {
			return err
		}
	}
	found := false
	for _, r := range t.Request.Resources {
		if r.Kind != Firewall && r.Kind != DNS {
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
		if r.Kind == Firewall || r.Kind == DNS {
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

// ValidateProviderReturns requires explicit, owned return routes for every
// authorized source. A provider cannot assume the physical default route will
// return private/virtual addresses. This does not enable host IP forwarding.
func ValidateProviderReturns(r Request) error {
	for _, v := range r.Resources {
		if v.Kind != Firewall {
			continue
		}
		guard, err := DecodeGuard(v)
		if err != nil {
			return err
		}
		for _, guard := range GuardPolicies(guard) {
			if guard.Direction != "provider" {
				continue
			}
			for _, source := range guard.Sources {
				src, _ := netip.ParsePrefix(source)
				for _, target := range guard.Destinations {
					dst, _ := netip.ParsePrefix(target)
					if src.Overlaps(dst) {
						return errors.New("provider source and target ranges overlap; isolated routing domain required")
					}
				}
				covered := false
				for _, res := range r.Resources {
					if res.Kind != Route {
						continue
					}
					var routes RouteSpec
					if json.Unmarshal(res.Spec, &routes) != nil {
						return errors.New("invalid provider return route")
					}
					for _, route := range routes.Routes {
						if route.Blackhole || route.Interface != guard.Interface || route.Destination != source {
							continue
						}
						for _, ruleRes := range r.Resources {
							if ruleRes.Kind != Rule {
								continue
							}
							var rule RuleSpec
							if json.Unmarshal(ruleRes.Spec, &rule) != nil {
								return errors.New("invalid provider return rule")
							}
							if !rule.BypassService && rule.Table == routes.Table && rule.Destination == source {
								covered = true
							}
						}
					}
				}
				if !covered {
					return errors.New("each provider source prefix requires an explicit owned return route and PBR rule")
				}
			}
		}
	}
	return nil
}
