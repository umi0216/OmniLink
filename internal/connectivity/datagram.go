package connectivity

// DatagramStreamAdapter explicitly preserves UDP message boundaries over an
// authenticated WireGuard stream. It does not claim unreliable native delivery.
const DatagramStreamAdapter = "udp-over-stream-v1"

func DatagramCapability() ExecutionCapability {
	return ExecutionCapability{Profile: StreamWireGuardProfile, Version: 1, Encoding: "target-datagram-v1", Input: Datagram, Carrier: Stream, Support: Adapted, Adapters: []string{DatagramStreamAdapter}, Networks: []string{"udp"}, Families: []string{"ipv4", "ipv6"}, DomainTarget: true, Limitations: []string{"reliable-stream-carrier", "head-of-line-blocking", "udp-payload-max-65507", "no-socks-fragmentation", "target-bound-replies"}}
}

func DatagramPortCapability() ExecutionCapability {
	c := DatagramCapability()
	c.Encoding = "fixed-datagram-v1"
	c.DomainTarget = false
	return c
}
