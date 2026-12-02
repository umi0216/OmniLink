package app

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func nativeFeedbackError(p []byte) []byte {
	h := 20
	if p[0]>>4 == 6 {
		h = 40
	}
	checksum := func(b []byte) uint16 {
		var n uint32
		for len(b) > 1 {
			n += uint32(binary.BigEndian.Uint16(b))
			b = b[2:]
		}
		if len(b) > 0 {
			n += uint32(b[0]) << 8
		}
		for n>>16 != 0 {
			n = n&65535 + n>>16
		}
		return ^uint16(n)
	}
	b := make([]byte, h+8+h+8)
	copy(b, p[:h])
	if h == 20 {
		b[9] = 1
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		copy(b[12:16], p[16:20])
		copy(b[16:20], p[12:16])
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:12], checksum(b[:20]))
		b[h], b[h+1] = 3, 3
	} else {
		b[6] = 58
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		copy(b[8:24], p[24:40])
		copy(b[24:40], p[8:24])
		b[h], b[h+1] = 1, 4
	}
	copy(b[h+8:], p[:h+8])
	sum := checksum(b[h:])
	if h == 40 {
		sum = packet.TransportChecksum(b, h)
	}
	binary.BigEndian.PutUint16(b[h+2:h+4], sum)
	return b
}
func TestNativeFeedbackWireGuardBusiness(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeWireGuardProfile, false, true)
}
func TestNativeFeedbackQUICBusiness(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeQUICProfile, true, true)
}
func TestNativeFeedbackAutomaticBinding(t *testing.T) {
	s, _ := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	c := meshConfig{Enabled: true, AutoConnect: true, Network: s.Network, Ownership: *s.Grants[0].Sources, Addresses: s.Addresses[1].Prefixes, Interface: "ol-mesh", Table: 24000, Path: "https", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
	m.native.Config = c
	if err := m.meshBindings(c); err != nil {
		t.Fatal(err)
	}
	before := m.bindings.disk.Bindings[0]
	p, err := resourceRule(s, before)
	if err != nil || len(p.Execution.Pipeline.Features) != 0 {
		t.Fatal("legacy binding altered", err)
	}
	c.ErrorFeedback = true
	m.native.Config = c
	if err := m.meshBindings(c); err != nil {
		t.Fatal(err)
	}
	after := m.bindings.disk.Bindings[0]
	if before.Ref.ID != after.Ref.ID || before.Ref.Revision == after.Ref.Revision {
		t.Fatal("feature change lacks revision")
	}
	p, err = resourceRule(s, after)
	if err != nil || !slices.Contains(p.Execution.Pipeline.Features, connectivity.EndpointICMPFeedback) || validateExecution(p) != nil {
		t.Fatal("feature not compiled", err)
	}
	p.Execution.Pipeline.Features = nil
	if validateExecution(p) == nil {
		t.Fatal("required feature stripped")
	}
}

func nativeFeedbackIPv6Request() []byte {
	b := make([]byte, 52)
	b[0], b[6], b[7] = 0x60, 17, 64
	binary.BigEndian.PutUint16(b[4:6], 12)
	src, dst := netip.MustParseAddr("fd42:247::2").As16(), netip.MustParseAddr("fd42:247::1").As16()
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	binary.BigEndian.PutUint16(b[40:42], 42000)
	binary.BigEndian.PutUint16(b[42:44], 8080)
	binary.BigEndian.PutUint16(b[44:46], 12)
	copy(b[48:], "mesh")
	binary.BigEndian.PutUint16(b[46:48], packet.TransportChecksum(b, 40))
	return b
}

func TestNativeFeedbackControlFault(t *testing.T) {
	testNativeControlFault(t, connectivity.NativeWireGuardProfile, true)
}

func TestMeshOptionsBindingAndRollingAdvertisement(t *testing.T) {
	s, _ := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.config.NetworkSocket = "/test/unused"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	c := meshConfig{Enabled: true, AutoConnect: true, IPv6Options: true, AdaptiveMTU: true, ErrorFeedback: true, Network: s.Network, Ownership: *s.Grants[0].Sources, Addresses: s.Addresses[1].Prefixes, Interface: "ol-mesh", Table: 24000, Profile: connectivity.NativeWireGuardProfile, Path: "auto", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
	m.native.Config = c
	if err := m.meshBindings(c); err != nil {
		t.Fatal(err)
	}
	b := m.bindingReport()[0]
	if !slices.Contains(b.Access.PacketFeatures, connectivity.IPv6BoundedOptions) {
		t.Fatal("option intent lost")
	}
	if !slices.Contains(b.Access.PacketFeatures, connectivity.AdaptiveDatagramMTU) {
		t.Fatal("adaptive MTU intent lost")
	}
	p, err := resourceRule(s, b)
	if err != nil || !slices.Contains(p.Execution.Pipeline.Features, connectivity.IPv6BoundedOptions) {
		t.Fatal("options not negotiated", err)
	}
	caps := m.peerReport().ExecutionCapabilities
	if len(caps) > 32 {
		t.Fatal("capability budget exceeded")
	}
	baseline, extended, adaptive := false, false, false
	for _, cap := range caps {
		if cap.Profile == connectivity.NativeWireGuardProfile {
			if slices.Contains(cap.Features, connectivity.AdaptiveDatagramMTU) {
				adaptive = true
			}
			if slices.Contains(cap.Features, connectivity.IPv6BoundedOptions) {
				extended = true
			} else {
				baseline = true
			}
		}
	}
	if !baseline || !extended || !adaptive {
		t.Fatal("rolling upgrade advertisements missing")
	}
}
