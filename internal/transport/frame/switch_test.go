package frame

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testEndpoint struct {
	in, out chan []byte
	done    chan struct{}
	once    sync.Once
}

func newTestEndpoint() *testEndpoint {
	return &testEndpoint{make(chan []byte, 256), make(chan []byte, 256), make(chan struct{}), sync.Once{}}
}
func (e *testEndpoint) ReadFrame() ([]byte, error) {
	select {
	case <-e.done:
		return nil, net.ErrClosed
	case f := <-e.in:
		return f, nil
	}
}
func (e *testEndpoint) WriteFrame(f []byte) error {
	select {
	case <-e.done:
		return net.ErrClosed
	case e.out <- append([]byte(nil), f...):
		return nil
	}
}
func (e *testEndpoint) Close() error { e.once.Do(func() { close(e.done) }); return nil }
func readTestFrame(t *testing.T, ch <-chan []byte, want []byte) {
	t.Helper()
	select {
	case got := <-ch:
		if !bytes.Equal(got, want) {
			t.Fatal("frame changed")
		}
	case <-time.After(time.Second):
		t.Fatal("no frame")
	}
}
func TestSwitchOwnershipSplitHorizonAndRevocation(t *testing.T) {
	local, a, b := newTestEndpoint(), newTestEndpoint(), newTestEndpoint()
	cMAC := MAC{2, 0, 0, 0, 0, 3}
	s, e := NewSwitch(context.Background(), local, []MAC{leftMAC})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	var revoked atomic.Bool
	current := func() error {
		if revoked.Load() {
			return errors.New("revoked")
		}
		return nil
	}
	allow := func([]byte, bool) bool { return true }
	pa := Port{ID: "a", Owner: "a", MACs: []MAC{rightMAC}, Endpoint: a, Allow: allow, Current: current}
	if e := s.Attach(pa); e != nil {
		t.Fatal(e)
	}
	pb := Port{ID: "b", Owner: "b", MACs: []MAC{cMAC}, Endpoint: b, Allow: allow, Current: func() error { return nil }}
	if e := s.Attach(pb); e != nil {
		t.Fatal(e)
	}
	collision := pa
	collision.ID = "c"
	collision.Owner = "c"
	collision.Endpoint = newTestEndpoint()
	defer collision.Endpoint.Close()
	if s.Attach(collision) == nil {
		t.Fatal("ambiguous MAC owner accepted")
	}
	f := ethernet(leftMAC, rightMAC, 0x0800, make([]byte, 20))
	local.in <- f
	readTestFrame(t, a.out, f)
	// A cannot use this node as L2 transit to B, even when its policy callback allows.
	a.in <- ethernet(rightMAC, cMAC, 0x0800, make([]byte, 20))
	// Multicast reaches local only; it must never be re-flooded into the overlay.
	broad := ethernet(rightMAC, Broadcast, 0x0806, make([]byte, 28))
	a.in <- broad
	readTestFrame(t, local.out, broad)
	select {
	case <-b.out:
		t.Fatal("overlay loop")
	default:
	}
	// A cannot learn or impersonate B's source MAC.
	a.in <- ethernet(cMAC, leftMAC, 0x0800, make([]byte, 20))
	reply := ethernet(rightMAC, leftMAC, 0x0800, make([]byte, 20))
	a.in <- reply
	readTestFrame(t, local.out, reply)
	revoked.Store(true)
	local.in <- f
	a.in <- reply
	s.Detach("a")
	select {
	case <-a.out:
		t.Fatal("revoked outgoing frame")
	default:
	}
	select {
	case <-local.out:
		t.Fatal("revoked incoming frame")
	default:
	}
	f = ethernet(leftMAC, cMAC, 0x0800, make([]byte, 20))
	local.in <- f
	readTestFrame(t, b.out, f)
}
func TestSwitchBoundedFloodAndShutdown(t *testing.T) {
	local, remote := newTestEndpoint(), newTestEndpoint()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, e := NewSwitch(ctx, local, []MAC{leftMAC})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Attach(Port{ID: "p", Owner: "p", MACs: []MAC{rightMAC}, Endpoint: remote, Allow: func([]byte, bool) bool { return true }, Current: func() error { return nil }}); e != nil {
		t.Fatal(e)
	}
	f := ethernet(leftMAC, Broadcast, 0x0806, make([]byte, 28))
	for range 200 {
		local.in <- f
	}
	until := time.Now().Add(time.Second)
	for s.Dropped() == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if s.Dropped() == 0 {
		t.Fatal("unbounded broadcast")
	}
	cancel()
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown stuck")
	}
	if s.Attach(Port{ID: "p", Owner: "p", MACs: []MAC{rightMAC}, Endpoint: remote, Allow: func([]byte, bool) bool { return true }, Current: func() error { return nil }}) == nil {
		t.Fatal("closed switch accepted port")
	}
}

func TestSwitchCountsDeniedLocalFramesWithoutCountingSuccessfulFallback(t *testing.T) {
	local, reply, request := newTestEndpoint(), newTestEndpoint(), newTestEndpoint()
	s, e := NewSwitch(context.Background(), local, []MAC{leftMAC})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	current := func() error { return nil }
	var allowed atomic.Bool
	if e = s.Attach(Port{ID: "return", Owner: "peer", MACs: []MAC{rightMAC}, Endpoint: reply, Return: true, Current: current, Allow: func([]byte, bool) bool { return false }}); e != nil {
		t.Fatal(e)
	}
	if e = s.Attach(Port{ID: "request", Owner: "peer", MACs: []MAC{rightMAC}, Endpoint: request, Current: current, Allow: func([]byte, bool) bool { return allowed.Load() }}); e != nil {
		t.Fatal(e)
	}
	f := ethernet(leftMAC, rightMAC, 0x0800, make([]byte, 20))
	local.in <- f
	for deadline := time.Now().Add(time.Second); s.Dropped() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("denied local frame not counted")
		}
		time.Sleep(time.Millisecond)
	}
	allowed.Store(true)
	before := s.Dropped()
	local.in <- f
	readTestFrame(t, request.out, f)
	if s.Dropped() != before {
		t.Fatal("successful fallback counted as dropped")
	}
}
