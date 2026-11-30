package connectivity

import (
	"stunturn/internal/model"
	"testing"
)

func TestNativeWireGuardCapabilityRequiresExactPeerProfile(t *testing.T) {
	c := NativeWireGuardCapability()
	r := Requirement{Input: Packet, AddressMode: "preserve", SourcePolicy: "source-set-v1", Networks: []string{"tcp", "udp", "icmp"}, Families: []string{"ipv4", "ipv6"}}
	if p := Negotiate(r, []ExecutionCapability{c}, []ExecutionCapability{c}); p.Support != Native || p.Pipeline.Carrier != Packet || len(p.Pipeline.Adapters) != 0 {
		t.Fatal(p)
	}
	if p := Negotiate(r, []ExecutionCapability{c}, []ExecutionCapability{NativePacketCapability()}); p.Support != Unsupported {
		t.Fatal("silently downgraded to stream")
	}
	changed := c
	changed.Version++
	if Negotiate(r, []ExecutionCapability{c}, []ExecutionCapability{changed}).Support != Unsupported {
		t.Fatal("version mismatch accepted")
	}
}
func TestNativeWireGuardPlanningKeepsAcquisitionAndProtocolSeparate(t *testing.T) {
	s := model.ServiceDefinition{Enabled: true, Kind: "network", Network: &model.NetworkPolicy{Targets: model.SourceAuthorization{RoutingDomain: "mesh", Allocations: []model.ResourceRef{{Network: "n", ID: "a", Revision: "r"}}, Prefixes: []string{"10.62.0.0/24", "fd42:62::/64"}}, Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}}
	a := model.AccessSpec{Mode: "mesh", Protocol: "ip-native", Networks: []string{"udp", "tcp"}, Families: []string{"ipv6", "ipv4"}}
	wire, p, err := PlanAccessForProfile(s, a, NativeWireGuardProfile)
	if err != nil || wire != "route" || p.Support != Native {
		t.Fatal(wire, p, err)
	}
	if _, _, err = PlanAccessForProfile(s, a, StreamWireGuardProfile); err == nil {
		t.Fatal("stream adaptation was implicit")
	}
	a.Adapters = []string{NativePacketAdapter}
	if _, p, err = PlanAccessForProfile(s, a, StreamWireGuardProfile); err != nil || p.Support != Adapted {
		t.Fatal(p, err)
	}
	if _, _, err = PlanAccessForProfile(s, a, NativeWireGuardProfile); err == nil {
		t.Fatal("ignored incompatible adapter")
	}
	if _, _, err = PlanAccessForProfile(s, a, "unknown"); err == nil {
		t.Fatal("unknown profile")
	}
}
