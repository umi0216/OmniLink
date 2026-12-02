package connectivity

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Faults affect only this test's loopback sockets, never host routes/firewalls.
type outagePacketConn struct {
	net.PacketConn
	until   *atomic.Int64
	dropped *atomic.Int64
}

func (c *outagePacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if time.Now().UnixNano() < c.until.Load() {
		c.dropped.Add(1)
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, a)
}

func TestPacketQUICOutageBoundary(t *testing.T) {
	for _, long := range []bool{false, true} {
		name := "short-recovers"
		if long {
			name = "long-retires"
		}
		t.Run(name, func(t *testing.T) {
			var until, dropped atomic.Int64
			a, b, _, _ := quicPairWithCarrier(t, func(c net.PacketConn) net.PacketConn { return &outagePacketConn{c, &until, &dropped} })
			if _, err := a.Probe(context.Background()); err != nil {
				t.Fatal(err)
			}
			duration := 2 * time.Second
			if long {
				duration = 30 * time.Second
			}
			until.Store(time.Now().Add(duration).UnixNano())
			started := time.Now()
			_, err := a.Probe(context.Background())
			elapsed := time.Since(started)
			if dropped.Load() == 0 {
				t.Fatal("fault did not intercept real carrier traffic")
			}
			if !long {
				if err != nil {
					t.Fatal("short interruption did not recover", err)
				}
				if time.Now().UnixNano() < until.Load() {
					t.Fatal("probe completed inside bidirectional blackhole")
				}
				for _, pair := range [][2]string{{"10.60.1.1", "10.60.2.1"}, {"fd42:60:1::1", "fd42:60:2::1"}} {
					p := rawBusinessPacket(pair[0], pair[1], 1280)
					if err := a.WritePacket(p); err != nil {
						t.Fatal(err)
					}
					receiveQUIC(t, b, p)
				}
			} else {
				if err == nil {
					t.Fatal("blackhole reported healthy")
				}
				if elapsed > 12*time.Second {
					t.Fatal("health failure exceeded bounded retirement", elapsed)
				}
				done := make(chan error, 1)
				go func() { _, e := a.ReadPacket(); done <- e }()
				select {
				case e := <-done:
					if e == nil {
						t.Fatal("retired session still readable")
					}
				case <-time.After(time.Second):
					t.Fatal("retirement left packet reader stuck")
				}
			}
			t.Logf("blackhole=%s probe_duration=%s discarded_carrier_packets=%d retired=%t", duration, elapsed, dropped.Load(), long)
		})
	}
}
