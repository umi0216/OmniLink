package connectivity

import (
	"errors"
	"slices"
	"stunturn/internal/model"
)

type Support string

const (
	Native      Support = "native"
	Adapted     Support = "adapted"
	Unsupported Support = "unsupported"
)

// ExecutionCapability describes one implemented pipeline. Adapters are explicit,
// ordered and versioned; a stream transport never implicitly acquires IP semantics.
type ExecutionCapability struct {
	AddressMode  string   `json:"address_mode,omitempty"`
	SourcePolicy string   `json:"source_policy,omitempty"`
	Profile      string   `json:"profile"`
	Version      int      `json:"version"`
	Encoding     string   `json:"encoding"`
	Input        Payload  `json:"input"`
	Carrier      Payload  `json:"carrier"`
	Support      Support  `json:"support"`
	Adapters     []string `json:"adapters,omitempty"`
	Networks     []string `json:"networks"`
	Families     []string `json:"families"`
	DomainTarget bool     `json:"domain_target"`
	Limitations  []string `json:"limitations,omitempty"`
	Features     []string `json:"features,omitempty"`
}
type Requirement struct {
	Features        []string
	AddressMode     string
	SourcePolicy    string
	Input           Payload
	Networks        []string
	Families        []string
	DomainTarget    bool
	AllowedAdapters []string
}
type CapabilityPlan struct {
	Support  Support              `json:"support"`
	Code     string               `json:"code,omitempty"`
	Pipeline *ExecutionCapability `json:"pipeline,omitempty"`
}

func includes[T comparable](have, want []T) bool {
	for _, v := range want {
		if !slices.Contains(have, v) {
			return false
		}
	}
	return true
}
func (c ExecutionCapability) valid() bool {
	if len(c.Features) > 16 {
		return false
	}
	for i, f := range c.Features {
		if !knownPacketFeature(f) || f == AdaptiveDatagramMTU && c.Profile != NativeWireGuardProfile || c.Input != Packet || c.AddressMode != "preserve" || slices.Contains(c.Features[:i], f) {
			return false
		}
	}
	if c.Profile == "" || c.Version < 1 || c.Encoding == "" || !validPayload(c.Input) || !validPayload(c.Carrier) || len(c.Networks) == 0 || len(c.Families) == 0 {
		return false
	}
	if c.Input == Packet && (c.SourcePolicy != "source-set-v1" || c.AddressMode != "preserve" && c.AddressMode != "terminate") {
		return false
	}
	if c.Support == Native {
		return c.Input == c.Carrier && len(c.Adapters) == 0
	}
	return c.Support == Adapted && len(c.Adapters) > 0
}
func validPayload(p Payload) bool { return p == Stream || p == Datagram || p == Packet || p == Frame }
func Negotiate(req Requirement, local, remote []ExecutionCapability) CapabilityPlan {
	no := CapabilityPlan{Support: Unsupported, Code: "capability_mismatch"}
	if !validPayload(req.Input) || len(req.Networks) == 0 || len(req.Families) == 0 || len(local) > 32 || len(remote) > 32 || len(req.Features) > 16 {
		no.Code = "invalid_capability_request"
		return no
	}
	for _, level := range []Support{Native, Adapted} {
		for _, l := range local {
			if !l.valid() || !includes(l.Features, req.Features) || l.Support != level || l.Input != req.Input || l.AddressMode != req.AddressMode || l.SourcePolicy != req.SourcePolicy || !includes(l.Networks, req.Networks) || !includes(l.Families, req.Families) || req.DomainTarget && !l.DomainTarget || !includes(req.AllowedAdapters, l.Adapters) {
				continue
			}
			for _, r := range remote {
				if !r.valid() || !includes(r.Features, req.Features) || r.Profile != l.Profile || r.Version != l.Version || r.Encoding != l.Encoding || r.Input != l.Input || r.AddressMode != l.AddressMode || r.SourcePolicy != l.SourcePolicy || r.Carrier != l.Carrier || r.Support != l.Support || !slices.Equal(r.Adapters, l.Adapters) || !includes(r.Networks, req.Networks) || !includes(r.Families, req.Families) || req.DomainTarget && !r.DomainTarget {
					continue
				}
				// Only negotiated semantics, never the union of either side's claims.
				c := l
				c.Networks = append([]string(nil), req.Networks...)
				c.Families = append([]string(nil), req.Families...)
				c.DomainTarget = req.DomainTarget
				c.Adapters = append([]string(nil), l.Adapters...)
				c.Features = slices.Clone(req.Features)
				slices.Sort(c.Features)
				c.Features = slices.Compact(c.Features)
				c.Limitations = append(append([]string(nil), l.Limitations...), r.Limitations...)
				if slices.Contains(c.Features, EndpointICMPFeedback) {
					c.Limitations = slices.DeleteFunc(c.Limitations, func(v string) bool { return v == "icmp-echo-only" })
					c.Limitations = append(c.Limitations, "icmp-errors-endpoint-origin-only")
				}
				if slices.Contains(c.Features, IPv6BoundedOptions) {
					c.Limitations = slices.DeleteFunc(c.Limitations, func(v string) bool { return v == "no-ipv6-extensions" })
					c.Limitations = append(c.Limitations, "ipv6-options-max-128-bytes", "ipv6-immutable-skip-options-only", "no-ipv6-routing-header")
				}
				if slices.Contains(c.Features, AdaptiveDatagramMTU) {
					c.Limitations = append(c.Limitations, "authenticated-carrier-fragments", "datagram-mtu-512-to-1400")
				}
				slices.Sort(c.Limitations)
				c.Limitations = slices.Compact(c.Limitations)
				return CapabilityPlan{Support: level, Pipeline: &c}
			}
		}
	}
	return no
}

// LegacyCapability is the capability of an existing wire executor. It does not
// claim that any new protocol, TUN flow adapter or native routed network exists.
func LegacyCapability(protocol string) (Requirement, ExecutionCapability, error) {
	c := ExecutionCapability{Profile: "omnilink-wireguard-v1", Version: 1, Input: Stream, Carrier: Stream, Support: Native, Networks: []string{"tcp"}, Families: []string{"ipv4", "ipv6"}}
	r := Requirement{Input: Stream, Networks: []string{"tcp"}, Families: []string{"ipv4", "ipv6"}}
	switch protocol {
	case "", "tcp":
		c.Encoding = "fixed-stream-v1"
	case "http", "socks5":
		c.Encoding = "target-stream-v1"
		c.DomainTarget = true
		r.DomainTarget = true
	default:
		return r, c, errors.New("unsupported legacy protocol")
	}
	return r, c, nil
}
func PlanLegacy(protocol string) CapabilityPlan {
	r, c, err := LegacyCapability(protocol)
	if err != nil {
		return CapabilityPlan{Support: Unsupported, Code: "unsupported_legacy_protocol"}
	}
	return Negotiate(r, []ExecutionCapability{c}, []ExecutionCapability{c})
}

// Bind a negotiated plan to authenticated resource revisions. This digest is
// not a signature; it must travel inside the existing authenticated signaling.
func PlanDigest(network string, grantID, revision, provider, consumer string, p CapabilityPlan) string {
	return model.Digest(struct {
		Network, Grant, Revision, Provider, Consumer string
		Plan                                         CapabilityPlan
	}{network, grantID, revision, provider, consumer, p})
}

// PacketCapability describes the source-authorized packet executor. It cannot
// be selected by an old unscoped IP rule.
func PacketCapability() (Requirement, ExecutionCapability) {
	c := ExecutionCapability{Profile: "omnilink-wireguard-v1", Carrier: Stream}
	var r Requirement
	c.Version = 2
	c.Encoding = "ipv4-packet-v2"
	c.Input = Packet
	c.AddressMode = "preserve"
	c.SourcePolicy = "source-set-v1"
	c.Support = Adapted
	c.Adapters = []string{"ipv4-packet-over-stream-v2"}
	c.Networks = []string{"tcp", "udp"}
	c.Families = []string{"ipv4"}
	c.Limitations = []string{"source-preserving", "authority-source-set-required", "no-ipv6", "no-icmp", "no-fragments", "no-ip-options", "userspace-ip-termination", "reliable-stream-carrier"}
	r = Requirement{AddressMode: c.AddressMode, SourcePolicy: c.SourcePolicy, Input: Packet, Networks: []string{"tcp", "udp"}, Families: []string{"ipv4"}, AllowedAdapters: append([]string(nil), c.Adapters...)}
	return r, c
}

const DualStackPacketAdapter = "ip-packet-over-stream-v3"

// DualStackPacketCapability is explicitly negotiated. IPv4 v2 sessions retain
// their prior semantics; a v3 request cannot silently fall back to IPv4.
func DualStackPacketCapability() (Requirement, ExecutionCapability) {
	r, c := PacketCapability()
	c.Version, c.Encoding = 3, "ip-packet-v3"
	c.Families = []string{"ipv4", "ipv6"}
	c.Adapters = []string{DualStackPacketAdapter}
	c.Limitations = []string{"source-preserving", "authority-source-set-required", "no-icmp", "no-fragments", "no-ip-options", "no-ipv6-extensions", "ipv6-mtu-1280", "userspace-ip-termination", "reliable-stream-carrier"}
	r.Families, r.AllowedAdapters = append([]string(nil), c.Families...), append([]string(nil), c.Adapters...)
	return r, c
}
