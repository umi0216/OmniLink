package connectivity

import (
	"errors"
	"slices"
	"stunturn/internal/model"
)

const EndpointICMPFeedback = "endpoint-icmp-feedback-v1"
const IPv6BoundedOptions = "ipv6-bounded-options-v1"
const AdaptiveDatagramMTU = "authenticated-mtu-fragments-v1"

func knownPacketFeature(f string) bool {
	return f == EndpointICMPFeedback || f == IPv6BoundedOptions || f == AdaptiveDatagramMTU
}
func ValidPacketFeatures(a model.AccessSpec) bool {
	if len(a.PacketFeatures) > 3 || len(a.PacketFeatures) > 0 && a.Mode != "mesh" {
		return false
	}
	for i, f := range a.PacketFeatures {
		if !knownPacketFeature(f) || slices.Contains(a.PacketFeatures[:i], f) {
			return false
		}
	}
	return true
}

const NativePacketAdapter = "native-ip-over-stream-v1"

func NativePacketCapability() ExecutionCapability {
	return ExecutionCapability{Profile: "omnilink-wireguard-v1", Version: 1, Encoding: "native-ip-v1", Input: Packet, Carrier: Stream, Support: Adapted, Adapters: []string{NativePacketAdapter}, AddressMode: "preserve", SourcePolicy: "source-set-v1", Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Features: []string{EndpointICMPFeedback, IPv6BoundedOptions}, Limitations: []string{"kernel-ip-routing", "source-preserving", "authority-source-and-target-required", "reliable-stream-carrier", "mtu-1280", "icmp-echo-only", "no-fragments", "no-ip-options", "no-ipv6-extensions"}}
}
func nativeAccessCapability(s model.ServiceDefinition, a model.AccessSpec) (string, Requirement, ExecutionCapability, error) {
	c := NativePacketCapability()
	r := Requirement{Features: slices.Clone(a.PacketFeatures), Input: Packet, AddressMode: c.AddressMode, SourcePolicy: c.SourcePolicy, Networks: slices.Clone(a.Networks), Families: slices.Clone(a.Families), AllowedAdapters: slices.Clone(a.Adapters)}
	slices.Sort(r.Networks)
	slices.Sort(r.Families)
	if !s.Enabled || s.Network == nil || s.Network.Validate() != nil || a.Mode != "mesh" || a.Protocol != "ip-native" || a.Listen != "" || a.NetworkPlan != "" || !validSet(a.Networks, c.Networks) || !validSet(a.Families, c.Families) || !includes(s.Network.Networks, a.Networks) || !includes(s.Network.Families(), a.Families) {
		return "", r, c, errors.New("unsupported native network access")
	}
	return "route", r, c, nil
}
