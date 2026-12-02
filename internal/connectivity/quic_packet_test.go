package connectivity

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func quicPair(t *testing.T) (*PacketQUIC, *PacketQUIC, *rawPacketUDP, *rawPacketUDP) {
	return quicPairWithCarrier(t, nil)
}

func quicPairWithCarrier(t *testing.T, wrap func(net.PacketConn) net.PacketConn) (*PacketQUIC, *PacketQUIC, *rawPacketUDP, *rawPacketUDP) {
	t.Helper()
	a, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	b, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		a.Close()
		t.Fatal(e)
	}
	if wrap != nil {
		a, b = wrap(a), wrap(b)
	}
	ca, cb := &rawPacketUDP{PacketConn: a, peer: b.LocalAddr()}, &rawPacketUDP{PacketConn: b, peer: a.LocalAddr()}
	ka, e := NewQUICKey()
	if e != nil {
		t.Fatal(e)
	}
	kb, e := NewQUICKey()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); a.Close(); b.Close() })
	type result struct {
		w *PacketQUIC
		e error
	}
	done := make(chan result, 1)
	as, bs := []string{"10.60.1.0/24", "fd42:60:1::/64"}, []string{"10.60.2.0/24", "fd42:60:2::/64"}
	go func() { w, e := NewPacketQUIC(ctx, ca, ka, kb.Public(), true, as, bs); done <- result{w, e} }()
	wb, e := NewPacketQUIC(ctx, cb, kb, ka.Public(), false, bs, as)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { wb.Close() })
	r := <-done
	if r.e != nil {
		t.Fatal(r.e)
	}
	t.Cleanup(func() { r.w.Close() })
	return r.w, wb, ca, cb
}
func receiveQUIC(t *testing.T, w *PacketQUIC, want []byte) {
	t.Helper()
	done := make(chan []byte, 1)
	go func() { p, _ := w.ReadPacket(); done <- p }()
	select {
	case p := <-done:
		if !bytes.Equal(p, want) {
			t.Fatalf("packet changed: got %d want %d", len(p), len(want))
		}
	case <-time.After(3 * time.Second):
		w.Close()
		t.Fatal("packet timeout")
	}
}
func TestPacketQUICOriginalDualStackMultipleSources(t *testing.T) {
	a, b, ca, cb := quicPair(t)
	for _, row := range [][2]string{{"10.60.1.1", "10.60.2.1"}, {"10.60.1.50", "10.60.2.90"}, {"fd42:60:1::5", "fd42:60:2::6"}} {
		for _, size := range []int{80, 1000, 1001, 1280} {
			p := rawBusinessPacket(row[0], row[1], size)
			if e := a.WritePacket(p); e != nil {
				t.Fatal(e)
			}
			receiveQUIC(t, b, p)
			p = rawBusinessPacket(row[1], row[0], size)
			if e := b.WritePacket(p); e != nil {
				t.Fatal(e)
			}
			receiveQUIC(t, a, p)
		}
	}
	for _, w := range []*PacketQUIC{a, b} {
		if _, e := w.Probe(context.Background()); e != nil {
			t.Fatal(e)
		}
	}
	for _, c := range []*rawPacketUDP{ca, cb} {
		c.mu.Lock()
		largest, leaked := c.largest, c.leaked
		c.mu.Unlock()
		if largest > 1200 || leaked {
			t.Fatalf("carrier max=%d leaked=%v", largest, leaked)
		}
	}
}
func TestPacketQUICRejectsSpoofAndReplay(t *testing.T) {
	a, b, _, _ := quicPair(t)
	bad := rawBusinessPacket("10.90.1.1", "10.60.2.1", 1280)
	if a.WritePacket(bad) == nil {
		t.Fatal("local spoof accepted")
	}
	if e := a.send(0, bad); e != nil {
		t.Fatal(e)
	} // malicious authenticated peer bypassing local checks
	p := rawBusinessPacket("10.60.1.1", "10.60.2.1", 80)
	frame := make([]byte, quicFragmentHeader+len(p))
	frame[0] = 1
	binary.BigEndian.PutUint64(frame[2:10], 100)
	binary.BigEndian.PutUint16(frame[10:12], uint16(len(p)))
	frame[13] = 1
	copy(frame[14:], p)
	if e := a.connection.SendDatagram(frame); e != nil {
		t.Fatal(e)
	}
	receiveQUIC(t, b, p)
	if e := a.connection.SendDatagram(frame); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for b.dropped.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if b.dropped.Load() < 2 {
		t.Fatal("spoof/replay not rejected")
	}
	select {
	case <-b.incoming:
		t.Fatal("unauthorized packet delivered")
	default:
	}
}
func TestPacketQUICCloseUnblocks(t *testing.T) {
	a, b, _, _ := quicPair(t)
	done := make(chan struct{})
	go func() { defer close(done); a.ReadPacket() }()
	a.Close()
	a.Close()
	b.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("read stuck")
	}
	if a.WritePacket(rawBusinessPacket("10.60.1.1", "10.60.2.1", 80)) == nil {
		t.Fatal("write after close")
	}
}

func TestPacketQUICWrongPeerPinFails(t *testing.T) {
	for _, serverWrong := range []bool{false, true} {
		t.Run(map[bool]string{false: "client-rejects", true: "server-rejects"}[serverWrong], func(t *testing.T) {
			a, _ := net.ListenPacket("udp4", "127.0.0.1:0")
			b, _ := net.ListenPacket("udp4", "127.0.0.1:0")
			defer a.Close()
			defer b.Close()
			ka, _ := NewQUICKey()
			kb, _ := NewQUICKey()
			other, _ := NewQUICKey()
			ap, bp := kb.Public(), ka.Public()
			if serverWrong {
				ap = other.Public()
			} else {
				bp = other.Public()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				w, e := NewPacketQUIC(ctx, &udpPeer{a, b.LocalAddr()}, ka, ap, true, []string{"10.1.0.1/32"}, []string{"10.1.0.2/32"})
				if w != nil {
					w.Close()
				}
				done <- e
			}()
			w, e := NewPacketQUIC(ctx, &udpPeer{b, a.LocalAddr()}, kb, bp, false, []string{"10.1.0.2/32"}, []string{"10.1.0.1/32"})
			if e == nil {
				_, e = w.Probe(ctx)
				w.Close()
			}
			if e == nil {
				t.Fatal("wrong identity became usable")
			}
			if serverWrong && <-done == nil {
				t.Fatal("server accepted wrong client")
			}
			if !serverWrong {
				<-done
			}
		})
	}
}
func TestPacketQUICFragmentReorderingAndBoundedQueue(t *testing.T) {
	a, b, _, _ := quicPair(t)
	p := rawBusinessPacket("10.60.1.1", "10.60.2.1", 1280)
	send := func(id uint64, index int, body []byte) {
		t.Helper()
		f := make([]byte, 14+len(body))
		f[0] = 1
		binary.BigEndian.PutUint64(f[2:10], id)
		binary.BigEndian.PutUint16(f[10:12], 1280)
		f[12] = byte(index)
		f[13] = 2
		copy(f[14:], body)
		if e := a.connection.SendDatagram(f); e != nil {
			t.Fatal(e)
		}
	}
	send(1, 1, p[1000:])
	send(1, 1, p[1000:])
	send(1, 0, p[:1000])
	receiveQUIC(t, b, p)
	// An authenticated peer cannot grow the partial reassembly queue unbounded.
	for id := uint64(2); id < 35; id++ {
		send(id, 0, p[:1000])
		time.Sleep(time.Millisecond)
	}
	end := time.Now().Add(time.Second)
	for b.dropped.Load() == 0 && time.Now().Before(end) {
		time.Sleep(time.Millisecond)
	}
	if b.dropped.Load() == 0 {
		t.Fatal("partial queue not bounded")
	}
	// Complete one accepted assembly; a slot becomes usable again.
	send(2, 1, p[1000:])
	receiveQUIC(t, b, p)
	// Expired incomplete packets cannot block newer healthy traffic forever.
	time.Sleep(2100 * time.Millisecond)
	send(100, 1, p[1000:])
	send(100, 0, p[:1000])
	receiveQUIC(t, b, p)
}
func TestPacketQUICParentCancellation(t *testing.T) {
	a, b, _, _ := quicPair(t)
	a.cancel()
	// A canceled session rejects traffic even before its owner closes it.
	if a.WritePacket(rawBusinessPacket("10.60.1.1", "10.60.2.1", 80)) == nil {
		t.Fatal("canceled session write")
	}
	a.Close()
	b.Close()
}
