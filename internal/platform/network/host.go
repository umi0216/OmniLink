package network

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
)

const HostNetwork Kind = "host-network"

type HostParent struct {
	Index  int    `json:"index"`
	MAC    string `json:"mac"`
	BootID string `json:"boot_id"`
}
type HostSpec struct {
	ParentIdentity *HostParent `json:"parent_identity,omitempty"`
	Name           string      `json:"name"`
	Kind           string      `json:"kind"`
	Parent         string      `json:"parent,omitempty"`
	VLAN           int         `json:"vlan,omitempty"`
	MTU            int         `json:"mtu"`
	Addresses      []string    `json:"addresses"`
	Zone           HostZone    `json:"zone"`
	NAT            []HostNAT   `json:"nat,omitempty"`
	DHCP           *HostDHCP   `json:"dhcp,omitempty"`
}
type HostZone struct {
	Input   string     `json:"input"`
	Output  string     `json:"output"`
	Forward string     `json:"forward"`
	Rules   []HostRule `json:"rules,omitempty"`
}
type HostRule struct {
	Scope       string   `json:"scope,omitempty"`
	Direction   string   `json:"direction"`
	Action      string   `json:"action"`
	Family      string   `json:"family"`
	Protocol    string   `json:"protocol"`
	Source      string   `json:"source,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Ports       []uint16 `json:"ports,omitempty"`
}
type HostNAT struct {
	Kind        string `json:"kind"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Egress      string `json:"egress,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Port        uint16 `json:"port,omitempty"`
	ToAddress   string `json:"to_address,omitempty"`
	ToPort      uint16 `json:"to_port,omitempty"`
}
type HostDHCP struct {
	Start        string            `json:"start"`
	End          string            `json:"end"`
	LeaseSeconds int               `json:"lease_seconds"`
	Router       string            `json:"router,omitempty"`
	DNS          []string          `json:"dns,omitempty"`
	Reservations []HostReservation `json:"reservations,omitempty"`
}
type HostReservation struct {
	MAC     string `json:"mac"`
	Address string `json:"address"`
}

var hostName = regexp.MustCompile(`^ol-[a-z0-9-]{1,12}$`)
var deviceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

func hostResource(r Request) (Resource, bool) {
	for _, v := range r.Resources {
		if v.Kind == HostNetwork {
			return v, true
		}
	}
	return Resource{}, false
}
func ValidateHostRequest(r Request) error {
	if err := ValidateRequest(r); err != nil {
		return err
	}
	if r.Owner.Network != "local-system" || r.Owner.Node != "local" || len(r.Resources) != 1 || r.Resources[0].Kind != HostNetwork || r.KernelGuard || r.Mesh || r.Capture != nil || r.Selection != nil {
		return errors.New("host network requires an independent local-system transaction")
	}
	var s HostSpec
	if err := json.Unmarshal(r.Resources[0].Spec, &s); err != nil {
		return err
	}
	return ValidateHost(s)
}
func hostPrefix(text string) (netip.Prefix, error) {
	p, e := netip.ParsePrefix(text)
	if e != nil || p.String() != text || p.Addr().Is4In6() || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() {
		return netip.Prefix{}, errors.New("invalid LAN address")
	}
	return p, nil
}
func ValidateHost(s HostSpec) error {
	if !hostName.MatchString(s.Name) || s.Name == "ol-exit" || s.MTU < 1280 || s.MTU > 9000 || len(s.Addresses) < 1 || len(s.Addresses) > 16 {
		return errors.New("LAN needs a new ol-* interface, MTU 1280–9000 and 1–16 addresses")
	}
	if s.Kind == "vlan" {
		if !deviceName.MatchString(s.Parent) || s.Parent == "lo" || s.Parent == s.Name || s.VLAN < 1 || s.VLAN > 4094 {
			return errors.New("VLAN needs a parent interface and ID 1–4094")
		}
	} else if s.Kind != "bridge" || s.Parent != "" || s.VLAN != 0 || s.ParentIdentity != nil {
		return errors.New("interface type must be vlan or bridge")
	}
	var networks []netip.Prefix
	for _, text := range s.Addresses {
		p, e := hostPrefix(text)
		if e != nil {
			return e
		}
		if p.Bits() == 0 || p.Addr().Is4() && p.Bits() > 30 || p.Addr().Is6() && p.Bits() > 126 {
			return errors.New("LAN address requires a usable subnet")
		}
		if p.Addr() == p.Masked().Addr() || p.Addr().Is4() && !p.Contains(p.Addr().Next()) {
			return errors.New("LAN interface cannot use the subnet or broadcast address")
		}
		for _, n := range networks {
			if n.Overlaps(p) {
				return errors.New("LAN address subnets overlap")
			}
		}
		networks = append(networks, p)
	}
	for _, a := range []string{s.Zone.Input, s.Zone.Output, s.Zone.Forward} {
		if a != "accept" && a != "drop" {
			return errors.New("zone policies must be accept or drop")
		}
	}
	if len(s.Zone.Rules) > 64 || len(s.NAT) > 32 {
		return errors.New("zone supports at most 64 filter rules and 32 NAT rules")
	}
	for _, r := range s.Zone.Rules {
		if !slices.Contains([]string{"", "ingress", "egress"}, r.Scope) || r.Direction == "input" && r.Scope == "egress" || r.Direction == "output" && r.Scope == "ingress" {
			return errors.New("rule interface direction conflicts with chain")
		}
		if !slices.Contains([]string{"input", "output", "forward"}, r.Direction) || !slices.Contains([]string{"accept", "drop", "reject"}, r.Action) || !slices.Contains([]string{"ipv4", "ipv6"}, r.Family) || !slices.Contains([]string{"any", "tcp", "udp", "icmp"}, r.Protocol) || len(r.Ports) > 32 {
			return errors.New("invalid firewall rule")
		}
		if len(r.Ports) > 0 && r.Protocol != "tcp" && r.Protocol != "udp" {
			return errors.New("ports require TCP or UDP")
		}
		seenPorts := map[uint16]bool{}
		for _, p := range r.Ports {
			if p == 0 || seenPorts[p] {
				return errors.New("invalid or duplicate firewall port")
			}
			seenPorts[p] = true
		}
		for _, t := range []string{r.Source, r.Destination} {
			if t == "" {
				continue
			}
			p, e := netip.ParsePrefix(t)
			if e != nil || p != p.Masked() || p.String() != t || p.Addr().Is4In6() || p.Addr().Is4() != (r.Family == "ipv4") {
				return errors.New("rule requires canonical prefixes of the selected family")
			}
		}
	}
	for _, n := range s.NAT {
		if n.Kind == "masquerade" || n.Kind == "snat" {
			p, e := netip.ParsePrefix(n.Source)
			if e != nil || !p.Addr().Is4() || p != p.Masked() || !deviceName.MatchString(n.Egress) || n.Egress == s.Name || n.Egress == "lo" || n.Destination != "" || n.Protocol != "" || n.Port != 0 || n.ToPort != 0 {
				return errors.New("source NAT requires an IPv4 source and egress")
			}
			found := false
			for _, a := range networks {
				found = found || a.Masked() == p
			}
			if !found {
				return errors.New("NAT source must equal an owned LAN subnet")
			}
			if n.Kind == "snat" {
				a, e := netip.ParseAddr(n.ToAddress)
				if e != nil || !a.Is4() || !a.IsGlobalUnicast() {
					return errors.New("invalid SNAT address")
				}
			} else if n.ToAddress != "" {
				return errors.New("masquerade cannot specify translation address")
			}
		} else if n.Kind == "dnat" {
			a, e := netip.ParseAddr(n.ToAddress)
			if e != nil || !a.Is4() || !a.IsGlobalUnicast() || !slices.Contains([]string{"tcp", "udp"}, n.Protocol) || n.Port == 0 || n.ToPort == 0 || n.Source != "" || n.Egress != "" {
				return errors.New("invalid IPv4 destination NAT")
			}
			d, e := netip.ParseAddr(n.Destination)
			if e != nil || !d.Is4() {
				return errors.New("DNAT needs an exact LAN destination")
			}
			found := false
			for _, p := range networks {
				found = found || p.Addr() == d
			}
			if !found {
				return errors.New("DNAT destination must be an owned interface IP")
			}
		} else {
			return errors.New("unsupported NAT kind")
		}
	}
	if d := s.DHCP; d != nil {
		start, e := netip.ParseAddr(d.Start)
		end, f := netip.ParseAddr(d.End)
		if e != nil || f != nil || !start.Is4() || !end.Is4() || start.Compare(end) > 0 || d.LeaseSeconds < 120 || d.LeaseSeconds > 604800 || len(d.DNS) > 4 || len(d.Reservations) > 128 {
			return errors.New("invalid DHCPv4 range or lease time")
		}
		a4, b4 := start.As4(), end.As4()
		if binary.BigEndian.Uint32(b4[:])-binary.BigEndian.Uint32(a4[:]) >= 4096 {
			return errors.New("DHCP range supports at most 4096 addresses")
		}
		var subnet netip.Prefix
		for _, p := range networks {
			if p.Contains(start) && p.Contains(end) {
				subnet = p
				break
			}
		}
		if !subnet.IsValid() {
			return errors.New("DHCP range must lie in an owned IPv4 subnet")
		}
		usable := func(a netip.Addr) bool {
			if !a.Is4() || !subnet.Contains(a) || a == subnet.Masked().Addr() || a == subnet.Addr() {
				return false
			}
			next := a.Next()
			return next.IsValid() && subnet.Contains(next)
		}
		if !usable(start) || !usable(end) || start.Compare(subnet.Addr()) <= 0 && end.Compare(subnet.Addr()) >= 0 {
			return errors.New("DHCP range includes a reserved network, interface or broadcast address")
		}
		if d.Router != "" {
			a, e := netip.ParseAddr(d.Router)
			if e != nil || !subnet.Contains(a) || a == subnet.Masked().Addr() || !subnet.Contains(a.Next()) {
				return errors.New("DHCP router must be a usable address in the subnet")
			}
		}
		for _, text := range d.DNS {
			a, e := netip.ParseAddr(text)
			if e != nil || !a.Is4() || !a.IsGlobalUnicast() {
				return errors.New("DHCP DNS must be IPv4")
			}
		}
		macs, ips := map[string]bool{}, map[string]bool{}
		for _, r := range d.Reservations {
			m, e := net.ParseMAC(r.MAC)
			a, f := netip.ParseAddr(r.Address)
			if e != nil || len(m) != 6 || m[0]&1 != 0 || m.String() != r.MAC || f != nil || !usable(a) || macs[r.MAC] || ips[r.Address] {
				return errors.New("invalid or duplicate DHCP reservation")
			}
			macs[r.MAC] = true
			ips[r.Address] = true
		}
	}
	return nil
}
