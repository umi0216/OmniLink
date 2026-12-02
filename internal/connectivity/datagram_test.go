package connectivity

import (
	"stunturn/internal/model"
	"testing"
)

func TestDatagramNegotiatesExplicitAdapterAndScope(t *testing.T) {
	service, e := model.NormalizeLegacyService("n", "a", model.Service{Kind: "network-exit", Name: "exit", ID: "e", Hosts: []string{"*"}, Families: []string{"ipv4", "ipv6"}, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	spec := model.AccessSpec{Mode: "proxy", Protocol: "socks5-udp", Networks: []string{"udp"}, Families: []string{"ipv4", "ipv6"}, Adapters: []string{DatagramStreamAdapter}}
	wire, plan, e := PlanAccess(service, spec)
	if e != nil || wire != "udp" || plan.Support != Adapted || plan.Pipeline.Input != Datagram || plan.Pipeline.Carrier != Stream {
		t.Fatalf("wrong plan: %+v %v", plan, e)
	}
	old := spec
	old.Adapters = nil
	if _, _, e = PlanAccess(service, old); e == nil {
		t.Fatal("implicit adapter")
	}
	old = spec
	old.Networks = []string{"tcp", "udp"}
	if _, _, e = PlanAccess(service, old); e == nil {
		t.Fatal("silently dropped TCP")
	}
	for _, p := range []string{SSHProfile, ShadowsocksProfile, NativeWireGuardProfile} {
		if _, _, e = PlanAccessForProfile(service, spec, p); e == nil {
			t.Fatal("unsupported profile accepted", p)
		}
	}
	_, req, cap, _ := AccessCapability(service, spec)
	_, legacy, _ := LegacyCapability("socks5")
	if p := Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{legacy}); p.Support != Unsupported {
		t.Fatal("old peer acquired UDP")
	}
	service.Exit.Networks = []string{"tcp"}
	if _, _, e = PlanAccess(service, spec); e == nil {
		t.Fatal("TCP-only service expanded")
	}
}

func TestDatagramPortCannotBecomeTCPOrTargetProxy(t *testing.T) {
	s, e := model.NormalizeLegacyService("n", "a", model.Service{Kind: "tcp", Protocol: "udp", Target: "127.0.0.1:53", Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	a := model.AccessSpec{Mode: "port", Protocol: "udp", Adapters: []string{DatagramStreamAdapter}}
	wire, p, e := PlanAccess(s, a)
	if e != nil || wire != "udp-fixed" || p.Pipeline.Input != Datagram || p.Pipeline.DomainTarget {
		t.Fatal("bad UDP port plan", e, p)
	}
	for _, profile := range []string{SSHProfile, ShadowsocksProfile} {
		if _, _, e = PlanAccessForProfile(s, a, profile); e == nil {
			t.Fatal("TCP profile claimed UDP")
		}
	}
	a.Protocol = "tcp"
	a.Adapters = nil
	for _, profile := range []string{StreamWireGuardProfile, SSHProfile, ShadowsocksProfile} {
		if _, _, e = PlanAccessForProfile(s, a, profile); e == nil {
			t.Fatal("UDP service accepted TCP", profile)
		}
	}
}
