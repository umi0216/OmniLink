package model

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"
)

// BridgeDomain is authoritative segment identity. VNI is an encoding choice;
// neither a received VNI nor an interface name grants membership in the domain.
type BridgeDomain struct {
	Schema        int         `json:"schema"`
	Ref           ResourceRef `json:"ref"`
	Name          string      `json:"name"`
	RoutingDomain string      `json:"routing_domain"`
	VNI           uint32      `json:"vni"`
	MTU           int         `json:"mtu"`
	Enabled       bool        `json:"enabled"`
}

// MACAllocation binds a MAC to already-authorized IP ownership. It is separate
// from the host TAP, physical endpoints and an individual connection session.
type MACAllocation struct {
	Schema    int                 `json:"schema"`
	Ref       ResourceRef         `json:"ref"`
	Domain    ResourceRef         `json:"domain"`
	Owner     string              `json:"owner"`
	MAC       string              `json:"mac"`
	IPs       SourceAuthorization `json:"ips"`
	ExpiresAt time.Time           `json:"expires_at"`
	Enabled   bool                `json:"enabled"`
}
type FrameAuthorization struct {
	Domain      ResourceRef   `json:"domain"`
	Allocations []ResourceRef `json:"allocations"`
}
type FramePolicy struct {
	Families     []string           `json:"families"`
	Targets      FrameAuthorization `json:"targets"`
	Networks     []string           `json:"networks"`
	Ports        PortSet            `json:"ports"`
	BroadcastPPS int                `json:"broadcast_pps"`
}
type FrameSource struct {
	Allocation MACAllocation `json:"allocation"`
	IPs        SourcePolicy  `json:"ips"`
	LinkLocal  string        `json:"link_local"`
}
type FrameSourcePolicy struct {
	Domain    BridgeDomain  `json:"domain"`
	Owner     string        `json:"owner"`
	Sources   []FrameSource `json:"sources"`
	ExpiresAt time.Time     `json:"expires_at"`
}

func CanonicalMAC(value string) ([6]byte, error) {
	var result [6]byte
	m, e := net.ParseMAC(value)
	if e != nil || len(m) != 6 || m.String() != value || m[0]&1 != 0 {
		return result, errors.New("canonical unicast Ethernet MAC required")
	}
	copy(result[:], m)
	if result == [6]byte{} {
		return result, errors.New("zero MAC is not an owner")
	}
	return result, nil
}
func MACLinkLocal(mac [6]byte) netip.Addr {
	return netip.AddrFrom16([16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]})
}
func (d BridgeDomain) Validate() error {
	if d.Schema != 1 || d.Ref.Network == "" || d.Ref.ID == "" || d.Ref.Revision == "" || d.Name == "" || len(d.Name) > 100 || d.RoutingDomain == "" || len(d.RoutingDomain) > 64 || d.VNI == 0 || d.VNI > 0xffffff || d.MTU != 1280 {
		return errors.New("invalid bridge domain identity or capability")
	}
	return nil
}
func (a MACAllocation) Validate() error {
	if a.Schema != 1 || a.Ref.Network == "" || a.Ref.ID == "" || a.Ref.Revision == "" || a.Domain.Network != a.Ref.Network || a.Domain.ID == "" || a.Domain.Revision == "" || a.Owner == "" || a.ExpiresAt.IsZero() {
		return errors.New("invalid MAC allocation identity")
	}
	if _, e := CanonicalMAC(a.MAC); e != nil {
		return e
	}
	if len(a.IPs.Allocations) == 0 || len(a.IPs.Allocations) > 32 || a.IPs.RoutingDomain == "" {
		return errors.New("MAC allocation requires IP ownership")
	}
	_, e := ParseSourceSet(a.IPs.Prefixes)
	return e
}
func (p FramePolicy) Validate() error {
	if p.Targets.Domain.Network == "" || p.Targets.Domain.ID == "" || p.Targets.Domain.Revision == "" || len(p.Targets.Allocations) == 0 || len(p.Targets.Allocations) > 32 || p.BroadcastPPS < 1 || p.BroadcastPPS > 100 {
		return errors.New("bounded authorized frame policy required")
	}
	seen := map[ResourceRef]bool{}
	for _, ref := range p.Targets.Allocations {
		if ref.Network != p.Targets.Domain.Network || ref.ID == "" || ref.Revision == "" || seen[ref] {
			return errors.New("invalid frame ownership references")
		}
		seen[ref] = true
	}
	if len(p.Families) == 0 || len(p.Families) > 2 {
		return errors.New("frame address families required")
	}
	for i, f := range p.Families {
		if !slices.Contains([]string{"ipv4", "ipv6"}, f) || slices.Contains(p.Families[:i], f) {
			return errors.New("invalid frame family")
		}
	}
	if len(p.Networks) == 0 || len(p.Networks) > 3 {
		return errors.New("frame IP protocols required")
	}
	for i, n := range p.Networks {
		if !slices.Contains([]string{"tcp", "udp", "icmp"}, n) || slices.Contains(p.Networks[:i], n) {
			return errors.New("unsupported frame IP protocol")
		}
	}
	if p.Ports.All && len(p.Ports.Values) > 0 || !p.Ports.All && len(p.Ports.Values) == 0 || len(p.Ports.Values) > 64 {
		return errors.New("explicit frame IP port policy required")
	}
	for i, v := range p.Ports.Values {
		if v == 0 || slices.Contains(p.Ports.Values[:i], v) {
			return errors.New("invalid frame IP port")
		}
	}
	return nil
}

// ResolveFrameSources compiles only from trusted authority. A peer's frame or
// signaling description can never supply extra MACs, IP ranges or domain IDs.
func ResolveFrameSources(network, owner string, auth *FrameAuthorization, domains []BridgeDomain, macs []MACAllocation, addresses []AddressAllocation) (FrameSourcePolicy, error) {
	var out FrameSourcePolicy
	if auth == nil || auth.Domain.Network != network || owner == "" || len(auth.Allocations) == 0 || len(auth.Allocations) > 32 {
		return out, errors.New("frame source authority required")
	}
	for _, d := range domains {
		if d.Ref == auth.Domain && d.Enabled && d.Validate() == nil {
			out.Domain = d
			break
		}
	}
	if out.Domain.Ref.ID == "" {
		return out, errors.New("bridge domain unavailable")
	}
	out.Owner = owner
	seen := map[ResourceRef]bool{}
	seenMAC := map[string]bool{}
	for _, ref := range auth.Allocations {
		if ref.Network != network || seen[ref] {
			return FrameSourcePolicy{}, errors.New("duplicate or foreign MAC ownership")
		}
		seen[ref] = true
		var found *MACAllocation
		for i := range macs {
			if macs[i].Ref == ref {
				found = &macs[i]
				break
			}
		}
		if found == nil || !found.Enabled || found.Owner != owner || found.Domain != auth.Domain || found.Validate() != nil || seenMAC[found.MAC] || found.IPs.RoutingDomain != out.Domain.RoutingDomain {
			return FrameSourcePolicy{}, errors.New("MAC ownership unavailable")
		}
		seenMAC[found.MAC] = true
		ips, e := ResolveSources(network, owner, &found.IPs, addresses)
		if e != nil {
			return FrameSourcePolicy{}, e
		}
		until := found.ExpiresAt
		if ips.ExpiresAt.Before(until) {
			until = ips.ExpiresAt
		}
		if out.ExpiresAt.IsZero() || until.Before(out.ExpiresAt) {
			out.ExpiresAt = until
		}
		mac, _ := CanonicalMAC(found.MAC)
		copyAllocation := *found
		copyAllocation.IPs.Allocations = slices.Clone(found.IPs.Allocations)
		copyAllocation.IPs.Prefixes = slices.Clone(found.IPs.Prefixes)
		out.Sources = append(out.Sources, FrameSource{Allocation: copyAllocation, IPs: ips, LinkLocal: MACLinkLocal(mac).String()})
	}
	slices.SortFunc(out.Sources, func(a, b FrameSource) int { return slices.Compare([]byte(a.Allocation.MAC), []byte(b.Allocation.MAC)) })
	return out, nil
}
