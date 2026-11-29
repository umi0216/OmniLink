package model

import (
	"errors"
	"slices"
)

// NetworkPolicy publishes routed addresses owned by the provider. The address
// references are resolved against authority, not trusted merely because a node
// advertises them. It applies equally to node addresses and delegated subnets.
type NetworkPolicy struct {
	Targets  SourceAuthorization `json:"targets"`
	Networks []string            `json:"networks"`
	Ports    PortSet             `json:"ports"`
}

func (p NetworkPolicy) Validate() error {
	if p.Targets.RoutingDomain == "" || len(p.Targets.Allocations) == 0 || len(p.Targets.Allocations) > 32 {
		return errors.New("network service requires target address ownership")
	}
	if _, err := ParseSourceSet(p.Targets.Prefixes); err != nil {
		return err
	}
	if len(p.Networks) == 0 || len(p.Networks) > 3 {
		return errors.New("network protocols required")
	}
	for i, n := range p.Networks {
		if !slices.Contains([]string{"tcp", "udp", "icmp"}, n) || slices.Contains(p.Networks[:i], n) {
			return errors.New("unsupported or duplicate routed protocol")
		}
	}
	if p.Ports.All && len(p.Ports.Values) > 0 || !p.Ports.All && len(p.Ports.Values) == 0 || len(p.Ports.Values) > 64 {
		return errors.New("explicit network port policy required")
	}
	for i, v := range p.Ports.Values {
		if v == 0 || slices.Contains(p.Ports.Values[:i], v) {
			return errors.New("invalid routed port")
		}
	}
	return nil
}
func (p NetworkPolicy) Families() []string {
	s, _ := ParseSourceSet(p.Targets.Prefixes)
	return s.Families()
}
