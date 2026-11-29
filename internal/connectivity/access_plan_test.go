package connectivity

import (
	"stunturn/internal/model"
	"testing"
)

func TestOneExitSupportsIndependentAccessPlans(t *testing.T) {
	service, _ := model.NormalizeLegacyService("n", "A", model.Service{ID: "exit", Kind: "exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443}})
	proxy := model.AccessSpec{Mode: "proxy", Protocol: "http", Networks: []string{"tcp"}, Families: []string{"ipv4", "ipv6"}}
	wire, plan, err := PlanAccess(service, proxy)
	if err != nil || wire != "http" || plan.Support != Native {
		t.Fatal(wire, plan, err)
	}
	packets := model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{PacketTCPAdapter}}
	wire, plan, err = PlanAccess(service, packets)
	if err != nil || wire != "http" || plan.Support != Adapted || plan.Pipeline.Encoding != "target-stream-v1" || plan.Pipeline.Input != Packet {
		t.Fatal(wire, plan, err)
	}
	for _, change := range []func(*model.AccessSpec){
		func(a *model.AccessSpec) { a.Networks = []string{"tcp", "udp"} },
		func(a *model.AccessSpec) { a.Families = []string{"ipv6"} },
		func(a *model.AccessSpec) { a.Adapters = nil },
		func(a *model.AccessSpec) { a.Mode = "tap" },
		func(a *model.AccessSpec) { a.NetworkPlan = "apply-routes" },
	} {
		bad := packets
		change(&bad)
		if _, _, err := PlanAccess(service, bad); err == nil {
			t.Fatal("unsupported access silently accepted", bad)
		}
	}
	// The existing UDP-capable exit can also offer a local TCP proxy; choosing
	// proxy does not grant it UDP or IPv6 semantics.
	udpService, _ := model.NormalizeLegacyService("n", "A", model.Service{ID: "same", Kind: "network-exit", Enabled: true, Hosts: []string{"*"}})
	proxy.Families = []string{"ipv4"}
	if _, p, e := PlanAccess(udpService, proxy); e != nil || p.Support != Native {
		t.Fatal(p, e)
	}
	packets.Networks = []string{"tcp", "udp"}
	packets.Adapters = []string{"ipv4-packet-over-stream-v1"}
	if wire, p, e := PlanAccess(udpService, packets); e != nil || wire != "ip" || p.Support != Adapted {
		t.Fatal(wire, p, e)
	}
	service.Exit.Hosts = []string{"example.com"}
	packets.Networks = []string{"tcp"}
	packets.Adapters = []string{PacketTCPAdapter}
	if _, _, e := PlanAccess(service, packets); e == nil {
		t.Fatal("packet guessed original domain")
	}
}
