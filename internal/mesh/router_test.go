package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"stunturn/internal/transport/packet"
	"sync/atomic"
	"testing"
	"time"
)

func testUDP(src, dst string, sp, dp uint16) []byte {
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
		sum = sum&65535 + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(b[20:22], sp)
	binary.BigEndian.PutUint16(b[22:24], dp)
	binary.BigEndian.PutUint16(b[24:26], 12)
	copy(b[28:], "mesh")
	binary.BigEndian.PutUint16(b[26:28], packet.TransportChecksum(b, 20))
	return b
}
func TestRouterConcurrentPeersAndIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host, device := net.Pipe()
	defer host.Close()
	r := New(packet.NewStream(device))
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() { r.Close(); <-done }()
	endpoints := []packet.Endpoint{}
	revoked := []*atomic.Bool{{}, {}}
	finished := make(chan error, 2)
	for i, target := range []string{"10.42.0.2", "10.42.0.3"} {
		a, b := net.Pipe()
		endpoints = append(endpoints, packet.NewStream(b))
		guard := packet.NewNativeGuard(func(f packet.NativeFlow) error {
			if revoked[i].Load() || f.Source.String() != "10.42.0.1" || f.Destination.String() != target {
				return errors.New("denied")
			}
			return nil
		})
		go func() { finished <- r.Attach(ctx, Link{ID: target, Endpoint: packet.NewStream(a), Guard: guard}) }()
	}
	defer func() {
		for _, e := range endpoints {
			e.Close()
		}
		for range 2 {
			<-finished
		}
	}()
	deadline := time.Now().Add(time.Second)
	for r.Links() != 2 {
		if time.Now().After(deadline) {
			t.Fatal("links missing")
		}
		time.Sleep(time.Millisecond)
	}
	for i, target := range []string{"10.42.0.2", "10.42.0.3"} {
		p := testUDP("10.42.0.1", target, 42000, 8080)
		if e := packet.Write(host, p); e != nil {
			t.Fatal(e)
		}
		got, e := endpoints[i].ReadPacket()
		if e != nil || string(got) != string(p) {
			t.Fatal("wrong peer or changed packet", e)
		}
		reply := testUDP(target, "10.42.0.1", 8080, 42000)
		go endpoints[i].WritePacket(reply)
		host.SetReadDeadline(time.Now().Add(time.Second))
		got, e = packet.Read(host)
		if e != nil || string(got) != string(reply) {
			t.Fatal("wrong reply", e)
		}
	}
	// Counters measure successful packet forwarding in both directions.
	deadline = time.Now().Add(time.Second)
	for {
		metrics := r.Metrics()
		good := len(metrics.Links) == 2
		for _, l := range metrics.Links {
			good = good && l.RXBytes == 32 && l.TXBytes == 32 && l.Rejected == 0 && !l.Started.IsZero()
		}
		if good {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("incorrect live metrics: %+v", metrics)
		}
		time.Sleep(time.Millisecond)
	}
	// Cancel one peer. Shared device and unrelated traffic remain available.
	endpoints[0].Close()
	p := testUDP("10.42.0.1", "10.42.0.3", 42001, 8080)
	packet.Write(host, p)
	if got, e := endpoints[1].ReadPacket(); e != nil || string(got) != string(p) {
		t.Fatal("independent peer interrupted", e)
	}
	revoked[1].Store(true)
	go endpoints[1].WritePacket(testUDP("10.42.0.3", "10.42.0.1", 8080, 42001))
	host.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, e := packet.Read(host); e == nil {
		t.Fatal("revoked reply injected")
	}
}

func TestRouterDistinguishesPeerFailureFromLocalShutdown(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "peer-carrier", true: "local-interface"}[local], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			host, device := net.Pipe()
			defer host.Close()
			r := New(packet.NewStream(device))
			defer r.Close()
			a, b := net.Pipe()
			defer b.Close()
			finished := make(chan error, 1)
			go func() {
				finished <- r.Attach(ctx, Link{ID: "peer", Endpoint: packet.NewStream(a), Guard: packet.NewNativeGuard(func(packet.NativeFlow) error { return nil })})
			}()
			deadline := time.Now().Add(time.Second)
			for r.Links() != 1 {
				if time.Now().After(deadline) {
					t.Fatal("attachment missing")
				}
				time.Sleep(time.Millisecond)
			}
			if local {
				r.Close()
			} else {
				b.Close()
			}
			select {
			case e := <-finished:
				var peer *EndpointError
				if errors.As(e, &peer) == local {
					t.Fatalf("wrong fault classification local=%v: %T %v", local, e, e)
				}
			case <-time.After(time.Second):
				t.Fatal("failed link not retired")
			}
		})
	}
}
