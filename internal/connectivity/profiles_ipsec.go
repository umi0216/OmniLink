package connectivity

const NativeIPsecProfile = "omnilink-native-ipsec-v1"

func NativeIPsecCapability() ExecutionCapability {
	return ExecutionCapability{Profile: NativeIPsecProfile, Version: 1, Encoding: "ikev2-esp-ip-v1", Input: Packet, Carrier: Packet, Support: Native, AddressMode: "preserve", SourcePolicy: "source-set-v1", Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Features: []string{EndpointICMPFeedback, IPv6BoundedOptions}, Limitations: []string{"kernel-ip-routing", "source-preserving", "authority-source-and-target-required", "mtu-1280", "full-size-path-admission", "icmp-echo-only", "no-fragments", "no-ip-options", "no-ipv6-extensions", "transport-protocol-253-reserved", "linux-xfrm-manager-required", "two-routing-hops", "max-8-local-sessions"}}
}
