package connectivity

import (
	"errors"
	"slices"
	"stunturn/internal/model"
)

const SSHProfile = "omnilink-ssh-v1"

func SSHCapabilities() []ExecutionCapability {
	_, base, _ := LegacyCapability("http")
	values := []ExecutionCapability{base, PacketTCPCapability(), DualStackTCPCapability()}
	for i := range values {
		values[i] = sshCapability(values[i])
	}
	return values
}
func sshCapability(c ExecutionCapability) ExecutionCapability {
	c.Profile = SSHProfile
	c.Encoding = "ssh-direct-tcpip-v1"
	c.Limitations = append(slices.Clone(c.Limitations), "ssh-public-key-pinned", "no-ssh-shell", "no-remote-forward", "no-udp", "https-stream-path-only")
	return c
}
func sshAccessCapability(s model.ServiceDefinition, a model.AccessSpec) (string, Requirement, ExecutionCapability, error) {
	if a.Mode == "dns" {
		return "", Requirement{}, ExecutionCapability{}, errors.New("SSH channels lack independent DNS query deadlines")
	}
	return streamAccessCapability(s, a, sshCapability)
}
