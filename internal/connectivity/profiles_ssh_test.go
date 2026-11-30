package connectivity

import (
	"stunturn/internal/model"
	"testing"
)

func TestSSHAcquisitionCapabilitiesAndNoSilentDowngrade(t *testing.T) {
	testStreamAcquisitionCapabilities(t, SSHProfile, SSHCapabilities())
}
func TestShadowsocksAcquisitionCapabilitiesAndNoSilentDowngrade(t *testing.T) {
	testStreamAcquisitionCapabilities(t, ShadowsocksProfile, ShadowsocksCapabilities())
}
func testStreamAcquisitionCapabilities(t *testing.T, profile string, caps []ExecutionCapability) {
	s, _ := model.NormalizeLegacyService("n", "A", model.Service{ID: "exit", Kind: "exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443}})
	for _, a := range []model.AccessSpec{
		{Mode: "proxy", Protocol: "socks5", Networks: []string{"tcp"}, Families: []string{"ipv4", "ipv6"}},
		{Mode: "packet-listener", Protocol: "ipv4", Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{PacketTCPAdapter}},
		{Mode: "packet-listener", Protocol: "ip", Networks: []string{"tcp"}, Families: []string{"ipv4", "ipv6"}, Adapters: []string{DualStackTCPAdapter}},
	} {
		_, req, c, e := AccessCapabilityForProfile(s, a, profile)
		if e != nil {
			t.Fatal(e)
		}
		p := Negotiate(req, caps, []ExecutionCapability{c})
		if p.Support == Unsupported || p.Pipeline.Profile != profile {
			t.Fatal(p)
		}
		if a.Mode == "packet-listener" && p.Support != Adapted {
			t.Fatal("implicit packet semantics")
		}
		_, base, e := PlanAccess(s, a)
		if e != nil {
			t.Fatal(e)
		}
		if Negotiate(req, []ExecutionCapability{c}, []ExecutionCapability{*base.Pipeline}).Support != Unsupported {
			t.Fatal("fallback to other profile")
		}
		a.Adapters = nil
		if a.Mode == "packet-listener" {
			if _, _, e = PlanAccessForProfile(s, a, profile); e == nil {
				t.Fatal("packet adapter not explicit")
			}
		}
	}
	s.Exit.Networks = []string{"tcp", "udp"}
	for _, a := range []model.AccessSpec{
		{Mode: "packet-listener", Protocol: "ip", Networks: []string{"tcp", "udp"}, Families: []string{"ipv4"}, Adapters: []string{DualStackPacketAdapter}},
		{Mode: "mesh", Protocol: "ip-native", Networks: []string{"tcp"}, Families: []string{"ipv4"}},
	} {
		if _, _, e := PlanAccessForProfile(s, a, profile); e == nil {
			t.Fatal("SSH claimed unsupported access", a)
		}
	}
}

func TestSSHDNSAcquisitionRequiresDeadlineAdapter(t *testing.T) {
	s, _ := model.NormalizeLegacyService("n", "A", model.Service{ID: "exit", Kind: "exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{53}})
	a := model.AccessSpec{Mode: "dns", Protocol: "tcp", Listen: "127.0.0.1:11053", Networks: []string{"tcp"}, Families: []string{"ipv4"}, DNS: &model.DNSAccess{Upstream: "8.8.8.8:53"}}
	if _, _, err := PlanAccessForProfile(s, a, SSHProfile); err == nil {
		t.Fatal("SSH DNS deadline support overstated")
	}
	if _, _, err := PlanAccessForProfile(s, a, ShadowsocksProfile); err != nil {
		t.Fatal("capability-specific DNS rejection leaked to supported transport", err)
	}
}
