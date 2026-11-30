package connectivity

import (
	"bytes"
	"context"
	"errors"
	"net"
	"stunturn/internal/transport/frame"
	"sync/atomic"
	"testing"
	"time"
)

func TestFrameQUICFullMTUAndRevocation(t *testing.T) {
	a, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	ka, _ := NewQUICKey()
	kb, _ := NewQUICKey()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var revoked atomic.Bool
	current := func() error {
		if revoked.Load() {
			return errors.New("revoked")
		}
		return nil
	}
	permit := func(f []byte, out bool) bool { _, ok := frame.Parse(f); return ok && current() == nil }
	type result struct {
		w *FrameQUIC
		e error
	}
	done := make(chan result, 1)
	go func() {
		w, e := NewFrameQUIC(ctx, &udpPeer{a, b.LocalAddr()}, ka, kb.Public(), true, 4096, permit, current)
		done <- result{w, e}
	}()
	wb, e := NewFrameQUIC(ctx, &udpPeer{b, a.LocalAddr()}, kb, ka.Public(), false, 4096, permit, current)
	if e != nil {
		t.Fatal(e)
	}
	defer wb.Close()
	r := <-done
	if r.e != nil {
		t.Fatal(r.e)
	}
	wa := r.w
	defer wa.Close()
	f := make([]byte, frame.MaxFrame)
	copy(f[:6], []byte{2, 0, 0, 0, 0, 2})
	copy(f[6:12], []byte{2, 0, 0, 0, 0, 1})
	f[12] = 8
	for _, pair := range [][2]*FrameQUIC{{wa, wb}, {wb, wa}} {
		if e := pair[0].WriteFrame(f); e != nil {
			t.Fatal(e)
		}
		got, e := pair[1].ReadFrame()
		if e != nil || !bytes.Equal(got, f) {
			t.Fatalf("frame changed: %v", e)
		}
		if _, e := pair[0].Probe(ctx); e != nil {
			t.Fatal(e)
		}
	}
	// An authenticated peer still cannot cross VNI. Bypass sender's wrapper.
	bad, _ := frame.EncodeVXLAN(f, 4097)
	if e := wa.send(0, bad); e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for wb.dropped.Load() == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if wb.dropped.Load() == 0 {
		t.Fatal("foreign VNI accepted")
	}
	// Queued data must not survive authorization revocation.
	if e := wa.WriteFrame(f); e != nil {
		t.Fatal(e)
	}
	until = time.Now().Add(time.Second)
	for len(wb.incoming) == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(wb.incoming) == 0 {
		t.Fatal("frame not queued")
	}
	revoked.Store(true)
	if _, e := wb.ReadFrame(); e == nil {
		t.Fatal("queued frame survived revocation")
	}
	if e := wa.WriteFrame(f); e == nil {
		t.Fatal("write survived revocation")
	}
}
func TestQUICSemanticALPNIsolation(t *testing.T) {
	k, _ := NewQUICKey()
	peer, _ := NewQUICKey()
	a, _ := k.tlsConfigFor(peer.Public(), true, packetQUICALPN)
	b, _ := k.tlsConfigFor(peer.Public(), false, frameQUICALPN)
	if a.NextProtos[0] == b.NextProtos[0] {
		t.Fatal("packet and frame share ALPN")
	}
	if _, e := k.tlsConfigFor(peer.Public(), false, "unknown"); e == nil {
		t.Fatal("unknown semantics accepted")
	}
}

func TestFrameQUICRejectsPacketHandshake(t *testing.T) {
	a, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ka, _ := NewQUICKey()
	kb, _ := NewQUICKey()
	done := make(chan error, 1)
	go func() {
		w, e := NewFrameQUIC(ctx, &udpPeer{a, b.LocalAddr()}, ka, kb.Public(), true, 42, func([]byte, bool) bool { return true }, func() error { return nil })
		if w != nil {
			w.Close()
		}
		done <- e
	}()
	w, e := NewPacketQUIC(ctx, &udpPeer{b, a.LocalAddr()}, kb, ka.Public(), false, []string{"198.18.0.1/32"}, []string{"198.18.0.2/32"})
	if w != nil {
		w.Close()
	}
	if e == nil {
		t.Error("packet negotiated frame semantics")
	}
	if <-done == nil {
		t.Fatal("frame accepted packet ALPN")
	}
}
