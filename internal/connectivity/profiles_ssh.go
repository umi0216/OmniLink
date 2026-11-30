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
	if s.Enabled && s.Kind == "port" && a.Mode == "port" && a.Protocol == "tcp" && a.NetworkPlan == "" && a.DNS == nil && len(a.Networks) == 0 && len(a.Families) == 0 && len(a.Adapters) == 0 {
		req, c, _ := LegacyCapability("http")
		// Target is fixed by the service. Domain support is a transport ability,
		// never permission to select a different provider-side endpoint.
		return "tcp", req, sshCapability(c), nil
	}
	wire, req, c, err := AccessCapability(s, a)
	if err != nil {
		return wire, req, c, err
	}
	if c.Carrier != Stream || wire == "ip" || wire == "route" || !slices.Equal(req.Networks, []string{"tcp"}) {
		return "", req, c, errors.New("SSH profile requires TCP stream semantics")
	}
	return wire, req, sshCapability(c), nil
}
