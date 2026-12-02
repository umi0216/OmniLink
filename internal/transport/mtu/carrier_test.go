package mtu

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type testDatagrams struct {
	incoming  chan []byte
	remote    *testDatagrams
	done      chan struct{}
	once      sync.Once
	limit     atomic.Int64
	sizeError atomic.Bool
	mu        sync.Mutex
	captured  [][]byte
}

func (d *testDatagrams) Read(b []byte) (int, error) {
	select {
	case <-d.done:
		return 0, io.EOF
	case p := <-d.incoming:
		if len(p) > len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, p), nil
	}
}
func (d *testDatagrams) Write(p []byte) (int, error) {
	if p[1] == 0 {
		d.mu.Lock()
		d.captured = append(d.captured, bytes.Clone(p))
		if len(d.captured) > 8 {
			d.captured = d.captured[len(d.captured)-8:]
		}
		d.mu.Unlock()
	}
	if len(p) > int(d.limit.Load()) {
		if d.sizeError.Load() {
			return 0, syscall.EMSGSIZE
		}
		return len(p), nil
	}
	select {
	case <-d.done:
		return 0, io.ErrClosedPipe
	case d.remote.incoming <- bytes.Clone(p):
		return len(p), nil
	}
}
func (d *testDatagrams) Close() error { d.once.Do(func() { close(d.done) }); return nil }
func testCarriers(t *testing.T, authorize func() error) (*Carrier, *Carrier, *testDatagrams, *testDatagrams) {
	t.Helper()
	a, b := &testDatagrams{incoming: make(chan []byte, 64), done: make(chan struct{})}, &testDatagrams{incoming: make(chan []byte, 64), done: make(chan struct{})}
	a.remote = b
	b.remote = a
	a.limit.Store(Ceiling)
	b.limit.Store(Ceiling)
	k1, k2 := [32]byte{1}, [32]byte{2}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	ca, e := New(ctx, a, k1, k2, authorize)
	if e != nil {
		t.Fatal(e)
	}
	cb, e := New(ctx, b, k2, k1, func() error { return nil })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cancel(); ca.Close(); cb.Close() })
	return ca, cb, a, b
}
func readRecord(t *testing.T, c *Carrier, want []byte) {
	t.Helper()
	out := make(chan []byte, 1)
	go func() {
		b := make([]byte, MaximumRecord)
		n, e := c.Read(b)
		if e != nil {
			out <- nil
		} else {
			out <- b[:n]
		}
	}()
	select {
	case b := <-out:
		if !bytes.Equal(b, want) {
			t.Fatal("changed record", len(b))
		}
	case <-time.After(2 * time.Second):
		c.Close()
		t.Fatal("record timed out")
	}
}
func until(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("state did not converge")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func TestMTUShrinkAndRecoveryPreserveRecordBoundaries(t *testing.T) {
	a, b, rawA, rawB := testCarriers(t, func() error { return nil })
	payload := bytes.Repeat([]byte("native-ip"), 200)
	if _, err := a.Write(payload); err != nil {
		t.Fatal(err)
	}
	readRecord(t, b, payload)
	until(t, func() bool { return a.Snapshot().PayloadMTU == Ceiling && b.Snapshot().PayloadMTU == Ceiling })
	rawA.limit.Store(600)
	rawB.limit.Store(600)
	until(t, func() bool { return a.Snapshot().PayloadMTU <= 600 && b.Snapshot().PayloadMTU <= 600 })
	if a.Snapshot().Recoveries == 0 || b.Snapshot().Recoveries == 0 {
		t.Fatal("black hole not recorded")
	}
	for _, pair := range [][2]*Carrier{{a, b}, {b, a}} {
		if _, err := pair[0].Write(payload); err != nil {
			t.Fatal(err)
		}
		readRecord(t, pair[1], payload)
	}
	// Recovery probes cannot silently increase data size before authenticated ACK.
	rawA.limit.Store(Ceiling)
	rawB.limit.Store(Ceiling)
	until(t, func() bool { return a.Snapshot().PayloadMTU > 600 && b.Snapshot().PayloadMTU > 600 })
	if _, err := a.Write(payload); err != nil {
		t.Fatal(err)
	}
	readRecord(t, b, payload)
}
func TestMTUAuthenticityReplayAndQueueBounds(t *testing.T) {
	a, b, rawA, rawB := testCarriers(t, func() error { return nil })
	p := bytes.Repeat([]byte{42}, MaximumRecord)
	if _, err := a.Write(p); err != nil {
		t.Fatal(err)
	}
	readRecord(t, b, p)
	rawA.mu.Lock()
	frames := append([][]byte(nil), rawA.captured...)
	rawA.mu.Unlock()
	start := b.Snapshot().Dropped
	for _, frame := range frames {
		rawB.incoming <- frame
		bad := bytes.Clone(frame)
		bad[4] ^= 128
		rawB.incoming <- bad
	}
	until(t, func() bool { return b.Snapshot().Dropped >= start+uint64(2*len(frames)) })
	// Directional keys prevent reflection back into the sender.
	reflected := a.Snapshot().Dropped
	rawA.incoming <- frames[0]
	until(t, func() bool { return a.Snapshot().Dropped > reflected })
	for i := 0; i < 100; i++ {
		if _, err := a.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	until(t, func() bool {
		return len(b.incoming) == cap(b.incoming) && b.Snapshot().Dropped > start+uint64(2*len(frames))
	})
	if _, err := a.Write(make([]byte, MaximumRecord+1)); err == nil {
		t.Fatal("record limit bypassed")
	}
}
func TestMTUSendRechecksAuthorizationAndCloseJoins(t *testing.T) {
	var denied atomic.Bool
	a, _, _, _ := testCarriers(t, func() error {
		if denied.Load() {
			return errors.New("revoked")
		}
		return nil
	})
	denied.Store(true)
	if _, err := a.Write([]byte("must-not-send")); err == nil {
		t.Fatal("revoked send succeeded")
	}
	done := make(chan struct{})
	go func() { a.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("close did not join")
	}
}
func TestMTUDiscoveryDoesNotConfuseSearchLossWithBlackHole(t *testing.T) {
	now := time.Now()
	d := newDiscovery()
	d.result(Base, true, now)
	d.result(Ceiling, false, now)
	if d.current != Base || d.misses != 0 || !d.healthy {
		t.Fatal("search loss damaged base")
	}
	d.result(1024, true, now)
	d.result(1024, false, now)
	if d.current != 1024 {
		t.Fatal("single loss reset MTU")
	}
	d.result(1024, false, now)
	if d.current != Base || d.healthy || d.recoveries != 1 {
		t.Fatal("blackhole not reset")
	}
}

func TestMTUExplicitSizeErrorRecoversWithoutClosing(t *testing.T) {
	a, b, rawA, _ := testCarriers(t, func() error { return nil })
	until(t, func() bool { return a.Snapshot().PayloadMTU == Ceiling })
	rawA.limit.Store(Base)
	rawA.sizeError.Store(true)
	if _, e := a.Write(bytes.Repeat([]byte{1}, 1000)); !errors.Is(e, syscall.EMSGSIZE) {
		t.Fatal("missing size error", e)
	}
	until(t, func() bool { return a.Snapshot().PayloadMTU == Base })
	payload := bytes.Repeat([]byte{2}, MaximumRecord)
	if _, e := a.Write(payload); e != nil {
		t.Fatal("carrier closed", e)
	}
	readRecord(t, b, payload)
}
func TestMTUExpiredPartialCannotBeResurrected(t *testing.T) {
	a, b, _, rawB := testCarriers(t, func() error { return nil })
	id := uint64(9000000000)
	frame := func(index byte) []byte {
		chunk := Base - overhead
		p := make([]byte, Base)
		p[0] = 1
		p[2] = index
		p[3] = 2
		binary.BigEndian.PutUint64(p[4:12], id)
		binary.BigEndian.PutUint16(p[12:14], uint16(chunk*2))
		binary.BigEndian.PutUint16(p[14:16], uint16(chunk))
		a.sign(p)
		return p
	}
	rawB.incoming <- frame(0)
	time.Sleep(2100 * time.Millisecond)
	rawB.incoming <- frame(1)
	rawB.incoming <- frame(0)
	until(t, func() bool { return b.Snapshot().Dropped >= 2 })
	if len(b.incoming) != 0 {
		t.Fatal("expired assembly revived")
	}
}
func TestMTURequiresAuthenticatedContext(t *testing.T) {
	raw := &testDatagrams{}
	for _, keys := range [][2][32]byte{{{}, {1}}, {{1}, {1}}, {{1}, {}}} {
		if _, e := New(context.Background(), raw, keys[0], keys[1], func() error { return nil }); e == nil {
			t.Fatal("untrusted keys")
		}
	}
	if _, e := New(context.Background(), raw, [32]byte{1}, [32]byte{2}, nil); e == nil {
		t.Fatal("missing authorization")
	}
}
