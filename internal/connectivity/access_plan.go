package connectivity

import (
	"errors"
	"net/netip"
	"slices"

	"stunturn/internal/model"
)

const PacketTCPAdapter = "ipv4-tcp-to-target-stream-v2"
const DualStackTCPAdapter = "ip-tcp-to-target-stream-v3"

func DualStackTCPCapability() ExecutionCapability {
	c := PacketTCPCapability()
	c.Version = 3
	c.Families = []string{"ipv4", "ipv6"}
	c.Adapters = []string{DualStackTCPAdapter}
	c.Limitations = []string{"authority-source-set-required", "source-terminated-at-consumer", "no-udp", "no-icmp", "no-fragments", "no-ip-options", "no-ipv6-extensions", "ipv6-mtu-1280", "consumer-userspace-tcp-termination"}
	return c
}

// PacketTCPCapability is a local IPv4 TCP stack adaptation, carried by the
// existing target stream protocol. It introduces no new remote wire protocol.
func PacketTCPCapability() ExecutionCapability {
	_, c, _ := LegacyCapability("http")
	c.AddressMode = "terminate"
	c.SourcePolicy = "source-set-v1"
	c.Version = 2
	c.Input = Packet
	c.Support = Adapted
	c.DomainTarget = false
	c.Families = []string{"ipv4"}
	c.Adapters = []string{PacketTCPAdapter}
	c.Limitations = []string{"authority-source-set-required", "source-terminated-at-consumer", "no-udp", "no-ipv6", "no-icmp", "no-fragments", "no-ip-options", "consumer-userspace-tcp-termination"}
	return c
}

func validSet(values, allowed []string) bool {
	if len(values) == 0 || len(values) > len(allowed) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range values {
		if seen[v] || !slices.Contains(allowed, v) {
			return false
		}
		seen[v] = true
	}
	return true
}

// AccessCapability plans against service semantics, independently of its legacy
// source kind. The caller must still negotiate both authenticated manifests.
func AccessCapability(s model.ServiceDefinition, a model.AccessSpec) (string, Requirement, ExecutionCapability, error) {
	if len(a.PacketFeatures) > 0 && (a.Mode != "mesh" || len(a.PacketFeatures) != 1 || a.PacketFeatures[0] != EndpointICMPFeedback) {
		return "", Requirement{}, ExecutionCapability{}, errors.New("unsupported packet features")
	}
	if a.Mode != "dns" && a.DNS != nil {
		return "", Requirement{}, ExecutionCapability{}, errors.New("DNS settings require DNS access")
	}
	if s.Enabled && s.Kind == "port" && s.Port != nil && s.Port.Protocol == "udp" {
		c := DatagramPortCapability()
		req := Requirement{Input: Datagram, Networks: []string{"udp"}, AllowedAdapters: append([]string(nil), a.Adapters...)}
		target, e := netip.ParseAddrPort(s.Port.Target)
		if e != nil {
			return "", req, c, e
		}
		family := "ipv4"
		if target.Addr().Is6() {
			family = "ipv6"
		}
		req.Families = []string{family}
		if a.Mode != "port" || a.Protocol != "udp" || len(a.Networks) != 0 || len(a.Families) != 0 || a.NetworkPlan != "" || !slices.Equal(a.Adapters, []string{DatagramStreamAdapter}) {
			return "", req, c, errors.New("UDP port requires explicit datagram adapter")
		}
		return "udp-fixed", req, c, nil
	}
	if s.Kind == "network" {
		return nativeAccessCapability(s, a)
	}
	var req Requirement
	var cap ExecutionCapability
	fail := func() (string, Requirement, ExecutionCapability, error) {
		return "", req, cap, errors.New("unsupported access or service capabilities")
	}
	if !s.Enabled || s.Kind != "egress" || s.Exit == nil || a.NetworkPlan != "" || !validSet(a.Networks, []string{"tcp", "udp"}) || !validSet(a.Families, []string{"ipv4", "ipv6"}) || !includes(s.Exit.Networks, a.Networks) || !includes(s.Exit.Families, a.Families) || len(a.Adapters) > 4 {
		return fail()
	}
	req.Networks = append([]string(nil), a.Networks...)
	req.Families = append([]string(nil), a.Families...)
	req.AllowedAdapters = append([]string(nil), a.Adapters...)
	slices.Sort(req.Networks)
	slices.Sort(req.Families)
	switch a.Mode {
	case "dns":
		if model.ValidateDNSAccess(a.Protocol, a.DNS) != nil || !slices.Equal(req.Networks, []string{"tcp"}) || len(a.Adapters) != 0 {
			return fail()
		}
		upstream := netip.MustParseAddrPort(a.DNS.Upstream)
		family := "ipv4"
		if upstream.Addr().Is6() {
			family = "ipv6"
		}
		if !slices.Equal(req.Families, []string{family}) || !s.Exit.Ports.Allows(upstream.Port()) || s.Exit.PublicOnly && !model.PublicAddress(upstream.Addr()) {
			return fail()
		}
		allowed := false
		for _, host := range s.Exit.Hosts {
			if host == "*" || host == upstream.Addr().String() {
				allowed = true
			}
		}
		if !allowed {
			return fail()
		}
		_, cap, _ = LegacyCapability("http")
		req.Input = Stream
		// The fixed resolver IP is the authorized target. Its DNS questions and
		// TLS SNI do not become permission to connect to arbitrary domain targets.
		return "http", req, cap, nil
	case "proxy":
		if a.Protocol == "socks5-udp" && slices.Equal(req.Networks, []string{"udp"}) && slices.Equal(a.Adapters, []string{DatagramStreamAdapter}) {
			req.Input = Datagram
			req.DomainTarget = true
			return "udp", req, DatagramCapability(), nil
		}
		if (a.Protocol != "http" && a.Protocol != "socks5") || !slices.Equal(req.Networks, []string{"tcp"}) || len(a.Adapters) != 0 {
			return fail()
		}
		_, cap, _ = LegacyCapability("http")
		req.Input = Stream
		req.DomainTarget = true
		return a.Protocol, req, cap, nil
	case "packet-listener":
		if (a.Protocol != "ipv4" && a.Protocol != "ip") || (a.Protocol == "ipv4" && !slices.Equal(req.Families, []string{"ipv4"})) {
			return fail()
		}
		// A packet carries no trustworthy original DNS name. Do not plan a usable
		// TUN access when the only allowed targets are domain names.
		ipTargets := false
		for _, h := range s.Exit.Hosts {
			if h == "*" {
				ipTargets = true
			}
			if _, err := netip.ParseAddr(h); err == nil {
				ipTargets = true
			}
		}
		if !ipTargets {
			return fail()
		}
		req.Input = Packet
		if slices.Contains(req.Networks, "udp") {
			_, cap = PacketCapability()
			if a.Protocol == "ip" {
				_, cap = DualStackPacketCapability()
			}
			req.AddressMode, req.SourcePolicy = cap.AddressMode, cap.SourcePolicy
			return "ip", req, cap, nil
		}
		cap = PacketTCPCapability()
		if a.Protocol == "ip" {
			cap = DualStackTCPCapability()
		}
		req.AddressMode, req.SourcePolicy = cap.AddressMode, cap.SourcePolicy
		return "http", req, cap, nil
	default:
		return fail()
	}
}
func PlanAccess(s model.ServiceDefinition, a model.AccessSpec) (string, CapabilityPlan, error) {
	protocol, req, cap, err := AccessCapability(s, a)
	if err != nil {
		return "", CapabilityPlan{Support: Unsupported, Code: "unsupported_access"}, err
	}
	plan := Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{cap})
	if plan.Support == Unsupported {
		return "", plan, errors.New("explicit supported adapter required")
	}
	return protocol, plan, nil
}
