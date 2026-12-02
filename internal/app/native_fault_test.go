package app

import (
	"encoding/binary"
	"net/netip"
	"stunturn/internal/authorization"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/platform/ipsec"
	"stunturn/internal/platform/network"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

// Actual Raft faults exercise the native policy/route-lease boundary. Kernel
// sockets and encrypted paths are separately covered by three-device acceptance.
func TestNativeMeshControlFaultPolicyAndKernelLease(t *testing.T) {
	testNativeControlFault(t, connectivity.StreamWireGuardProfile)
}
func TestNativeWireGuardControlFaultPolicyAndKernelLease(t *testing.T) {
	testNativeControlFault(t, connectivity.NativeWireGuardProfile)
}
func testNativeControlFault(t *testing.T, profile string, feedback ...bool) {
	ctx, gs, _, stop := replicatedCoordinators(t)
	s, b := nativeFixture(t, "authority-fault-network")
	if len(feedback) > 0 && feedback[0] {
		b.Access.PacketFeatures = []string{connectivity.EndpointICMPFeedback}
	}
	b.Profile = profile
	if connectivity.IsNativePacketProfile(profile) {
		b.Access.Adapters = nil
	}
	gs[0].config.ResourceContracts = true
	if e := gs[0].store.update(func(d *DiskState) error {
		d.Resources = s
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "provider"}, EnrolledNode{ID: "consumer"})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	p, e := resourceRule(s, b)
	if e != nil {
		t.Fatal(e)
	}
	waitFor(t, func() bool { return gs[0].plane.until().After(time.Now().Add(25 * time.Second)) })
	until := gs[0].plane.until()
	managers := []*ClientManager{}
	guards := []*packet.NativeGuard{}
	for i, who := range []string{"provider", "consumer"} {
		m := managerFixture(t)
		m.identity.NodeID = who
		m.bindings.disk.Network = s.Network
		m.bindings.disk.Consumer = who
		if who == "consumer" {
			m.bindings.disk.Bindings = []model.AccessBinding{b}
		} else {
			m.peering.services = []model.Service{s.Services[0].Local}
		}
		m.acceptResourceView(s, until)
		a := s.Addresses[i]
		m.native.Config = meshConfig{Enabled: true, Network: s.Network, Ownership: model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, Addresses: a.Prefixes, Interface: "ol-mesh", Table: 24500, Profile: profile, Path: "https", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
		lease := &authorization.Lease{}
		now := time.Now()
		if e := lease.Confirm(1, now, until, now, time.Minute); e != nil {
			t.Fatal(e)
		}
		m.peering.rules[p.ID] = p
		m.peering.leaseMode = true
		m.peering.leases[p.ID] = lease
		managers = append(managers, m)
		guards = append(guards, m.nativeGuard(p))
	}
	request, reply := nativeFaultUDP("10.247.0.2", "10.247.0.1", 42000, 8080), nativeFaultUDP("10.247.0.1", "10.247.0.2", 8080, 42000)
	check := func() {
		t.Helper()
		for i, m := range managers {
			if !guards[i].Allow(request, true) || !guards[i].Allow(reply, false) {
				t.Fatal("valid native packet denied", i)
			}
			if len(feedback) > 0 && feedback[0] && !guards[i].Allow(nativeFeedbackError(request), false) {
				t.Fatal("valid feedback denied during control failure")
			}
			if profile == connectivity.NativeIPsecProfile {
				d, e := m.ipsecLease(p)
				if e != nil || d.After(until) || time.Until(d) > ipsec.MaxLease {
					t.Fatal("IPsec executor lease exceeds authority", e, d)
				}
			}
			r, deadline, e := m.meshRequest(m.native.config())
			if e != nil || !r.Mesh || deadline.After(until) || time.Until(deadline) > network.MaxGuardLease {
				t.Fatal("invalid native kernel renewal", i, e, deadline)
			}
		}
	}
	check()
	if e := gs[0].plane.transfer(ctx, "c"); e != nil {
		t.Fatal(e)
	}
	check()
	stop(1)
	stop(2)
	for end := time.Now().Add(8 * time.Second); gs[0].cluster.Quorum() == nil && time.Now().Before(end); {
		time.Sleep(25 * time.Millisecond)
	}
	if gs[0].store.update(func(*DiskState) error { return nil }) == nil {
		t.Fatal("minority authority write accepted")
	}
	check()
	for _, m := range managers {
		if !m.nativeGuard(p).Allow(request, true) {
			t.Fatal("cached grant cannot start new native flow")
		}
	}
	// An established return must become unavailable when its authority expires.
	time.Sleep(max(0, time.Until(until)) + 20*time.Millisecond)
	for i, m := range managers {
		if guards[i].Allow(request, true) || guards[i].Allow(reply, false) || guards[i].Allow(nativeFeedbackError(request), false) {
			t.Fatal("expired native authorization accepted", i)
		}
		if profile == connectivity.NativeIPsecProfile {
			if _, e := m.ipsecLease(p); e == nil {
				t.Fatal("expired IPsec authority renewed")
			}
		}
		if _, _, e := m.meshRequest(m.native.config()); e == nil {
			t.Fatal("expired native kernel lease renewed")
		}
	}
}
func nativeFaultUDP(src, dst string, sp, dp uint16) []byte {
	b := make([]byte, 32)
	b[0] = 0x45
	b[8] = 64
	b[9] = 17
	binary.BigEndian.PutUint16(b[2:4], 32)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(b[20:22], sp)
	binary.BigEndian.PutUint16(b[22:24], dp)
	binary.BigEndian.PutUint16(b[24:26], 12)
	copy(b[28:], "mesh")
	binary.BigEndian.PutUint16(b[26:28], packet.TransportChecksum(b, 20))
	return b
}

func TestNativeQUICControlFaultPolicyAndKernelLease(t *testing.T) {
	testNativeControlFault(t, connectivity.NativeQUICProfile)
}
