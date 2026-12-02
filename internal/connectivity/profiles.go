package connectivity

import (
	"errors"
	"slices"
	"stunturn/internal/model"
)

const StreamWireGuardProfile = "omnilink-wireguard-v1"
const NativeWireGuardProfile = "omnilink-native-wireguard-v1"

func NativeWireGuardCapability() ExecutionCapability {
	return ExecutionCapability{Profile: NativeWireGuardProfile, Version: 1, Encoding: "wireguard-ip-v1", Input: Packet, Carrier: Packet, Support: Native, AddressMode: "preserve", SourcePolicy: "source-set-v1", Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Features: []string{EndpointICMPFeedback}, Limitations: []string{"kernel-ip-routing", "source-preserving", "authority-source-and-target-required", "mtu-1280", "full-size-path-admission", "icmp-echo-only", "no-fragments", "no-ip-options", "no-ipv6-extensions", "transport-protocol-253-reserved"}}
}
func ValidAccessProfile(profile string, a model.AccessSpec) bool {
	return profile == FrameQUICProfile && a.Mode == "frame" && a.Protocol == "ethernet" && len(a.Adapters) == 0 || profile == StreamWireGuardProfile || RequiresStreamPath(profile) && (a.Mode == "port" || a.Mode == "proxy" || a.Mode == "dns" || a.Mode == "packet-listener") || IsNativePacketProfile(profile) && a.Mode == "mesh" && a.Protocol == "ip-native" && len(a.Adapters) == 0
}
func AccessCapabilityForProfile(s model.ServiceDefinition, a model.AccessSpec, profile string) (string, Requirement, ExecutionCapability, error) {
	if len(a.PacketFeatures) > 0 && (a.Mode != "mesh" || len(a.PacketFeatures) != 1 || a.PacketFeatures[0] != EndpointICMPFeedback) {
		return "", Requirement{}, ExecutionCapability{}, errors.New("unsupported packet features")
	}
	if profile == FrameQUICProfile {
		return frameAccessCapability(s, a)
	}
	if profile == StreamWireGuardProfile {
		return AccessCapability(s, a)
	}
	if profile == SSHProfile {
		return sshAccessCapability(s, a)
	}
	if profile == ShadowsocksProfile {
		return streamAccessCapability(s, a, shadowsocksCapability)
	}
	if !IsNativePacketProfile(profile) {
		return "", Requirement{}, ExecutionCapability{}, errors.New("unsupported protocol profile")
	}
	c := NativeWireGuardCapability()
	if profile == NativeQUICProfile {
		c = NativeQUICCapability()
	}
	if profile == NativeIPsecProfile {
		c = NativeIPsecCapability()
	}
	req := Requirement{Features: slices.Clone(a.PacketFeatures), Input: Packet, AddressMode: c.AddressMode, SourcePolicy: c.SourcePolicy, Networks: slices.Clone(a.Networks), Families: slices.Clone(a.Families)}
	slices.Sort(req.Networks)
	slices.Sort(req.Families)
	if !s.Enabled || s.Kind != "network" || s.Network == nil || s.Network.Validate() != nil || a.Mode != "mesh" || a.Protocol != "ip-native" || a.Listen != "" || a.NetworkPlan != "" || a.DNS != nil || len(a.Adapters) != 0 || !validSet(a.Networks, c.Networks) || !validSet(a.Families, c.Families) || !includes(s.Network.Networks, a.Networks) || !includes(s.Network.Families(), a.Families) {
		return "", req, c, errors.New("native packet transport requires compatible authorized network access")
	}
	return "route", req, c, nil
}
func PlanAccessForProfile(s model.ServiceDefinition, a model.AccessSpec, profile string) (string, CapabilityPlan, error) {
	protocol, req, cap, err := AccessCapabilityForProfile(s, a, profile)
	if err != nil {
		return "", CapabilityPlan{Support: Unsupported, Code: "unsupported_profile_access"}, err
	}
	plan := Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{cap})
	if plan.Support == Unsupported {
		return "", plan, errors.New("explicit supported profile adapter required")
	}
	return protocol, plan, nil
}
