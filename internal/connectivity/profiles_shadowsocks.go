package connectivity

import "slices"

const ShadowsocksProfile = "omnilink-shadowsocks-v1"

func ShadowsocksCapabilities() []ExecutionCapability {
	_, base, _ := LegacyCapability("http")
	values := []ExecutionCapability{base, PacketTCPCapability(), DualStackTCPCapability()}
	for i := range values {
		values[i] = shadowsocksCapability(values[i])
	}
	return values
}
func shadowsocksCapability(c ExecutionCapability) ExecutionCapability {
	c.Profile = ShadowsocksProfile
	c.Encoding = "shadowsocks-chacha20-ietf-poly1305-v1"
	c.Limitations = append(slices.Clone(c.Limitations), "ephemeral-peer-secret", "session-replay-cache", "no-target-connect-ack", "no-udp", "https-stream-path-only")
	return c
}
