package connectivity

const NativeQUICProfile = "omnilink-native-quic-v1"

func IsNativePacketProfile(profile string) bool {
	return profile == NativeWireGuardProfile || profile == NativeQUICProfile || profile == NativeIPsecProfile
}
func NativeQUICCapability() ExecutionCapability {
	return ExecutionCapability{Profile: NativeQUICProfile, Version: 1, Encoding: "quic-datagram-ip-v1", Input: Packet, Carrier: Packet, Support: Native, AddressMode: "preserve", SourcePolicy: "source-set-v1", Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Features: []string{EndpointICMPFeedback, IPv6BoundedOptions}, Limitations: []string{"kernel-ip-routing", "source-preserving", "authority-source-and-target-required", "mtu-1280", "full-size-path-admission", "icmp-echo-only", "no-fragments", "no-ip-options", "no-ipv6-extensions", "transport-fragments-max-2", "no-0rtt"}}
}
