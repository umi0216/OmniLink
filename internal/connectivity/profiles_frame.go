package connectivity

import (
	"errors"
	"slices"
	"stunturn/internal/model"
)

const FrameQUICProfile = "omnilink-frame-vxlan-quic-v1"

func FrameQUICCapability() ExecutionCapability {
	return ExecutionCapability{Profile: FrameQUICProfile, Version: 1, Encoding: "vxlan-frame-v1", Input: Frame, Carrier: Frame, Support: Native, AddressMode: "preserve", SourcePolicy: "mac-ip-set-v1", Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}, Limitations: []string{"ethernet-untagged", "single-mac-local-tap", "max-8-local-domains", "authority-mac-ip-required", "mtu-1280", "arp-nd-guarded", "no-router-advertisements", "broadcast-limited", "split-horizon", "no-0rtt"}}
}
func frameAccessCapability(s model.ServiceDefinition, a model.AccessSpec) (string, Requirement, ExecutionCapability, error) {
	c := FrameQUICCapability()
	req := Requirement{Input: Frame, AddressMode: c.AddressMode, SourcePolicy: c.SourcePolicy, Networks: slices.Clone(a.Networks), Families: slices.Clone(a.Families)}
	slices.Sort(req.Networks)
	slices.Sort(req.Families)
	if !s.Enabled || s.Kind != "frame" || s.Frame == nil || s.Frame.Validate() != nil || a.Mode != "frame" || a.Protocol != "ethernet" || a.Listen != "" || a.NetworkPlan != "" || a.DNS != nil || len(a.Adapters) != 0 || !validSet(a.Networks, c.Networks) || !validSet(a.Families, c.Families) || !includes(s.Frame.Networks, a.Networks) || !includes(s.Frame.Families, a.Families) {
		return "", req, c, errors.New("frame access requires authorized Ethernet service and explicit compatible profile")
	}
	return "ethernet", req, c, nil
}
