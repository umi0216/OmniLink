package network

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

// ForwardingSpec attaches an existing LAN to an owned overlay. It neither owns
// the physical interface nor grants access. Before is captured by the privileged
// manager, signed into the preview, and journaled before any change.
type ForwardingSpec struct {
	Interface string            `json:"interface"`
	Overlay   string            `json:"overlay"`
	Family    string            `json:"family"`
	Prefixes  []string          `json:"prefixes"`
	Before    *ForwardingBefore `json:"before,omitempty"`
}
type ForwardingBefore struct {
	Index         int    `json:"index"`
	MAC           string `json:"mac"`
	BootID        string `json:"boot_id"`
	Forward       int    `json:"forward"`
	AcceptRA      int    `json:"accept_ra"`
	ForceForward  int    `json:"force_forward"`
	GlobalForward int    `json:"global_forward"`
}

var physicalInterface = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

func validateForwarding(s ForwardingSpec) error {
	if !physicalInterface.MatchString(s.Interface) || s.Interface == "all" || s.Interface == "default" || s.Interface == "lo" || strings.HasPrefix(s.Interface, "ol-") || s.Interface == s.Overlay || s.Overlay == "" || (s.Family != "ipv4" && s.Family != "ipv6") || len(s.Prefixes) == 0 || len(s.Prefixes) > 64 {
		return errors.New("invalid physical forwarding attachment")
	}
	seen := map[string]bool{}
	for _, text := range s.Prefixes {
		p, err := netip.ParsePrefix(text)
		if err != nil || p != p.Masked() || text != p.String() || p.Addr().Is4In6() || p.Addr().Is6() != (s.Family == "ipv6") || p.Bits() == 0 || p.Addr().IsLoopback() || p.Addr().IsMulticast() || p.Addr().IsLinkLocalUnicast() || seen[text] {
			return errors.New("invalid attached LAN prefix")
		}
		seen[text] = true
	}
	if b := s.Before; b != nil && (b.Index <= 0 || len(b.BootID) != 36 || b.Forward < 0 || b.Forward > 1 || b.AcceptRA < 0 || b.AcceptRA > 2 || b.GlobalForward < 0 || b.GlobalForward > 1 || b.ForceForward < -1 || b.ForceForward > 1 || s.Family == "ipv4" && b.AcceptRA != 0) {
		return errors.New("invalid physical forwarding preimage")
	}
	return nil
}

func forwardingCovered(r Request, s ForwardingSpec) error {
	forward := false
	for _, res := range r.Resources {
		if res.Kind == TUN {
			var i InterfaceSpec
			json.Unmarshal(res.Spec, &i)
			forward = forward || i.Name == s.Overlay && i.Forward
		}
	}
	if !forward {
		return errors.New("physical attachment requires overlay forwarding")
	}
	for _, text := range s.Prefixes {
		p, _ := netip.ParsePrefix(text)
		covered := false
		for _, res := range r.Resources {
			if res.Kind != Firewall {
				continue
			}
			g, err := DecodeGuard(res)
			if err != nil {
				return err
			}
			if g.Interface != s.Overlay {
				continue
			}
			for _, policy := range GuardPolicies(g) {
				local := policy.Sources
				if policy.Direction == "provider" {
					local = policy.Destinations
				}
				for _, text := range local {
					allowed, _ := netip.ParsePrefix(text)
					if allowed.Addr().BitLen() == p.Addr().BitLen() && allowed.Bits() <= p.Bits() && allowed.Contains(p.Addr()) {
						covered = true
					}
				}
			}
		}
		if !covered {
			return errors.New("physical prefix is outside authorized local policy")
		}
	}
	return nil
}
