package connectivity

import "testing"

func TestDualStackCapabilityCannotDowngradeToIPv4(t *testing.T) {
	r, dual := DualStackPacketCapability()
	_, old := PacketCapability()
	if Negotiate(r, []ExecutionCapability{dual}, []ExecutionCapability{old}).Support != Unsupported {
		t.Fatal("dual-stack request fell back to IPv4")
	}
	if p := Negotiate(r, []ExecutionCapability{dual}, []ExecutionCapability{dual}); p.Support != Adapted || p.Pipeline.Version != 3 || len(p.Pipeline.Families) != 2 {
		t.Fatal("dual-stack semantics missing", p)
	}
	r.Families = []string{"ipv6"}
	if p := Negotiate(r, []ExecutionCapability{dual}, []ExecutionCapability{dual}); p.Pipeline == nil || len(p.Pipeline.Families) != 1 || p.Pipeline.Families[0] != "ipv6" {
		t.Fatal("explicit IPv6 requirement widened", p)
	}
}

func TestCapabilitiesDoNotDowngradeOrInventAdapters(t *testing.T) {
	req, cap := PacketCapability()
	p := Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{cap})
	if p.Support != Adapted || p.Pipeline.Input != Packet || p.Pipeline.Carrier != Stream || len(p.Pipeline.Adapters) != 1 {
		t.Fatal(p)
	}
	req.AllowedAdapters = nil
	if Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{cap}).Support != Unsupported {
		t.Fatal("silent adaptation")
	}
	req, cap = PacketCapability()
	remote := cap
	remote.Networks = []string{"tcp"}
	if Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{remote}).Support != Unsupported {
		t.Fatal("silently dropped UDP")
	}
	remote = cap
	remote.Version++
	if Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{remote}).Support != Unsupported {
		t.Fatal("wire version mismatch")
	}
	remote = cap
	remote.Families = []string{"ipv6"}
	if Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{remote}).Support != Unsupported {
		t.Fatal("silently changed address family")
	}
	req.Input = Frame
	if Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{cap}).Support != Unsupported {
		t.Fatal("TAP converted implicitly")
	}
}
func TestNativePacketAndFrameAreIndependentOfStreams(t *testing.T) {
	// Test-only offers prove the planner does not force future executors into TCP.
	for _, kind := range []Payload{Packet, Frame} {
		cap := ExecutionCapability{Profile: "test-native", Version: 1, Encoding: "test", Input: kind, Carrier: kind, Support: Native, Networks: []string{"test"}, Families: []string{"test"}}
		if kind == Packet {
			cap.AddressMode = "preserve"
			cap.SourcePolicy = "source-set-v1"
		}
		req := Requirement{AddressMode: cap.AddressMode, SourcePolicy: cap.SourcePolicy, Input: kind, Networks: []string{"test"}, Families: []string{"test"}}
		plan := Negotiate(req, []ExecutionCapability{cap}, []ExecutionCapability{cap})
		if plan.Support != Native || plan.Pipeline.Carrier != kind || len(plan.Pipeline.Adapters) != 0 {
			t.Fatal(plan)
		}
	}
	p := PlanLegacy("http")
	if PlanDigest("n", "g", "v", "A", "B", p) == PlanDigest("other", "g", "v", "A", "B", p) {
		t.Fatal("network omitted from plan")
	}
}
