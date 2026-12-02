package connectivity

import (
	"slices"
	"testing"
)

func TestFeedbackCapabilityNegotiation(t *testing.T) {
	c := NativePacketCapability()
	req := Requirement{Input: Packet, AddressMode: c.AddressMode, SourcePolicy: c.SourcePolicy, Networks: []string{"udp"}, Families: c.Families, AllowedAdapters: c.Adapters}
	p := Negotiate(req, []ExecutionCapability{c}, []ExecutionCapability{c})
	if p.Pipeline == nil || len(p.Pipeline.Features) != 0 {
		t.Fatal("unrequested feedback enabled")
	}
	req.Features = []string{EndpointICMPFeedback}
	p = Negotiate(req, []ExecutionCapability{c}, []ExecutionCapability{c})
	if p.Pipeline == nil || !slices.Contains(p.Pipeline.Features, EndpointICMPFeedback) {
		t.Fatal("feedback not negotiated")
	}
	old := c
	old.Features = nil
	for _, pair := range [][2]ExecutionCapability{{c, old}, {old, c}} {
		p = Negotiate(req, []ExecutionCapability{pair[0]}, []ExecutionCapability{pair[1]})
		if p.Support != Unsupported {
			t.Fatal("required feature silently downgraded")
		}
		legacy := req
		legacy.Features = nil
		p = Negotiate(legacy, []ExecutionCapability{pair[0]}, []ExecutionCapability{pair[1]})
		if p.Pipeline == nil || len(p.Pipeline.Features) != 0 {
			t.Fatal("old peer base plan lost")
		}
	}
	c.Features = []string{"unimplemented"}
	if Negotiate(req, []ExecutionCapability{c}, []ExecutionCapability{c}).Support != Unsupported {
		t.Fatal("unknown feature supported")
	}
}
