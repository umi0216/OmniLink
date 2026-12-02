package connectivity

import (
	"errors"
	"slices"
	"stunturn/internal/model"
)

func RequiresStreamPath(profile string) bool {
	return profile == SSHProfile || profile == ShadowsocksProfile
}

func streamAccessCapability(s model.ServiceDefinition, a model.AccessSpec, adapt func(ExecutionCapability) ExecutionCapability) (string, Requirement, ExecutionCapability, error) {
	if s.Enabled && (s.Port == nil || s.Port.Protocol == "") && model.FixedStreamKind(s.Kind) && a.Mode == "port" && a.Protocol == "tcp" && a.NetworkPlan == "" && a.DNS == nil && len(a.Networks) == 0 && len(a.Families) == 0 && len(a.Adapters) == 0 {
		req, c, _ := LegacyCapability("http")
		// Target is fixed by the service. Domain support is a transport ability,
		// never permission to select a different provider-side endpoint.
		return "tcp", req, adapt(c), nil
	}
	wire, req, c, err := AccessCapability(s, a)
	if err != nil {
		return wire, req, c, err
	}
	if c.Carrier != Stream || wire == "ip" || wire == "route" || !slices.Equal(req.Networks, []string{"tcp"}) {
		return "", req, c, errors.New("selected stream profile requires TCP stream semantics")
	}
	return wire, req, adapt(c), nil
}
