package connectivity

import (
	"slices"
	"stunturn/internal/model"
	"testing"
)

func TestIPv6OptionFeatureNeverSilentlyDowngrades(t *testing.T) {
	for _, c := range []ExecutionCapability{NativePacketCapability(), NativeWireGuardCapability(), NativeQUICCapability(), NativeIPsecCapability()} {
		req := Requirement{Features: []string{EndpointICMPFeedback, IPv6BoundedOptions}, Input: Packet, AddressMode: c.AddressMode, SourcePolicy: c.SourcePolicy, Networks: c.Networks, Families: c.Families, AllowedAdapters: c.Adapters}
		old := c
		old.Features = []string{EndpointICMPFeedback}
		if Negotiate(req, []ExecutionCapability{c}, []ExecutionCapability{old}).Support != Unsupported {
			t.Fatal("old endpoint silently accepted options", c.Profile)
		}
		p := Negotiate(req, []ExecutionCapability{c}, []ExecutionCapability{c})
		if p.Pipeline == nil || !slices.Contains(p.Pipeline.Features, IPv6BoundedOptions) || slices.Contains(p.Pipeline.Limitations, "no-ipv6-extensions") {
			t.Fatal(p)
		}
		req.Features = nil
		base := Negotiate(req, []ExecutionCapability{c}, []ExecutionCapability{old})
		if base.Pipeline == nil || len(base.Pipeline.Features) > 0 || !slices.Contains(base.Pipeline.Limitations, "no-ipv6-extensions") {
			t.Fatal("base semantics changed")
		}
	}
	for _, a := range []model.AccessSpec{{Mode: "proxy", PacketFeatures: []string{IPv6BoundedOptions}}, {Mode: "mesh", PacketFeatures: []string{IPv6BoundedOptions, IPv6BoundedOptions}}, {Mode: "mesh", PacketFeatures: []string{"unknown"}}} {
		if ValidPacketFeatures(a) {
			t.Fatal("invalid feature binding", a)
		}
	}
}
