package network

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
)

// NAT is an explicit address treatment. It grants no additional destinations
// and never replaces the original source authorization or return-flow check.
type NATSpec struct {
	Mode      string      `json:"mode"`
	Interface string      `json:"interface"`
	Overlay   string      `json:"overlay"`
	Family    string      `json:"family"`
	Policies  []GuardSpec `json:"policies"`
}

func prefixesCover(have, want []string) bool {
	for _, text := range want {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return false
		}
		covered := false
		for _, text := range have {
			q, err := netip.ParsePrefix(text)
			if err == nil && q.Addr().BitLen() == p.Addr().BitLen() && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}
func guardScopeCovers(have, want GuardSpec) bool {
	if have.PublicOnly && !want.PublicOnly || have.Direction != want.Direction || !prefixesCover(have.Sources, want.Sources) || !prefixesCover(have.Destinations, want.Destinations) {
		return false
	}
	for _, n := range want.Networks {
		if !slices.Contains(have.Networks, n) {
			return false
		}
	}
	if len(have.Ports) > 0 {
		if len(want.Ports) == 0 {
			return false
		}
		for _, p := range want.Ports {
			if !slices.Contains(have.Ports, p) {
				return false
			}
		}
	}
	return true
}
func validateNAT(r Request, s NATSpec) error {
	if s.Mode != "masquerade" || s.Overlay == "" || (s.Family != "ipv4" && s.Family != "ipv6") || len(s.Policies) == 0 || len(s.Policies) > 64 {
		return errors.New("invalid NAT intent")
	}
	var attachment *ForwardingSpec
	var guard *GuardSpec
	for _, res := range r.Resources {
		if res.Kind == Forwarding {
			var a ForwardingSpec
			if json.Unmarshal(res.Spec, &a) == nil && a.Interface == s.Interface && a.Overlay == s.Overlay && a.Family == s.Family {
				attachment = &a
			}
		}
		if res.Kind == Firewall {
			var g GuardSpec
			if json.Unmarshal(res.Spec, &g) == nil && g.Interface == s.Overlay {
				guard = &g
			}
		}
	}
	if attachment == nil || guard == nil || !guard.PostDNAT || guard.Forwarding == nil || !*guard.Forwarding {
		return errors.New("NAT requires an explicit physical attachment and post-DNAT guarded forwarding")
	}
	for _, p := range s.Policies {
		if p.PublicOnly || p.Capture != nil || p.Direction != "provider" || p.Interface != "" || p.Forwarding != nil || p.PostDNAT || len(p.Policies) > 0 {
			return errors.New("NAT only treats inbound provider traffic")
		}
		q := p
		q.Interface = s.Overlay
		if err := ValidateGuard(q); err != nil {
			return err
		}
		for _, list := range [][]string{p.Sources, p.Destinations} {
			for _, text := range list {
				prefix, _ := netip.ParsePrefix(text)
				if prefix.Addr().Is6() != (s.Family == "ipv6") {
					return errors.New("NAT address family mismatch")
				}
			}
		}
		if !prefixesCover(attachment.Prefixes, p.Destinations) {
			return errors.New("NAT target outside attached LAN")
		}
		covered := false
		for _, allowed := range GuardPolicies(*guard) {
			if guardScopeCovers(allowed, p) {
				covered = true
				break
			}
		}
		if !covered {
			return errors.New("NAT exceeds current source/target/protocol authorization")
		}
	}
	return nil
}
