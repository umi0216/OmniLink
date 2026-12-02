package transit

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/qos"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memoryEndpoint struct {
	in, out chan []byte
	done    chan struct{}
	once    sync.Once
}

func newMemoryEndpoint() *memoryEndpoint {
	return &memoryEndpoint{in: make(chan []byte, 8), out: make(chan []byte, 8), done: make(chan struct{})}
}
func (e *memoryEndpoint) ReadPacket() ([]byte, error) {
	select {
	case <-e.done:
		return nil, io.EOF
	case b := <-e.in:
		return b, nil
	}
}
func (e *memoryEndpoint) WritePacket(b []byte) error {
	select {
	case <-e.done:
		return io.ErrClosedPipe
	case e.out <- bytes.Clone(b):
		return nil
	}
}
func (e *memoryEndpoint) Close() error { e.once.Do(func() { close(e.done) }); return nil }
func datagram(source, target string, sp, dp uint16) []byte {
	b := make([]byte, 1280)
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	copy(b[12:16], netip.MustParseAddr(source).AsSlice())
	copy(b[16:20], netip.MustParseAddr(target).AsSlice())
	binary.BigEndian.PutUint16(b[20:22], sp)
	binary.BigEndian.PutUint16(b[22:24], dp)
	binary.BigEndian.PutUint16(b[24:26], uint16(len(b)-20))
	binary.BigEndian.PutUint16(b[26:28], packet.TransportChecksum(b, 20))
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	return b
}
func TestTransitBoundedQueueChecksAfterShapingAndClosesPair(t *testing.T) {
	h := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	left, right := newMemoryEndpoint(), newMemoryEndpoint()
	var revoked atomic.Bool
	guard := func() *packet.NativeGuard {
		return packet.NewNativeGuard(func(f packet.NativeFlow) error {
			if revoked.Load() || f.Source.String() != "10.0.0.1" || f.Destination.String() != "10.0.0.2" {
				return errors.New("denied")
			}
			return nil
		})
	}
	done := make(chan error, 2)
	c := qos.Config{Mode: "fair", BytesPerSecond: 1280, Packets: 4}
	go func() { done <- h.Join(ctx, "path", 0, Leg{left, guard()}, c) }()
	go func() { done <- h.Join(ctx, "path", 1, Leg{right, guard()}, c) }()
	for until := time.Now().Add(time.Second); !h.Ready("path"); {
		if time.Now().After(until) {
			t.Fatal("pair not ready")
		}
		time.Sleep(time.Millisecond)
	}
	p := datagram("10.0.0.1", "10.0.0.2", 42000, 8080)
	left.in <- p
	select {
	case got := <-right.out:
		if got[8] != 63 {
			t.Fatal("TTL not decremented")
		}
	case <-time.After(time.Second):
		t.Fatal("packet not forwarded")
	}
	left.in <- datagram("10.0.0.1", "10.0.0.2", 42001, 8080)
	// Let the second packet reach the shaper; revoke while its budget waits.
	time.Sleep(50 * time.Millisecond)
	revoked.Store(true)
	for until := time.Now().Add(2 * time.Second); h.Snapshot("path").Denied == 0; {
		if time.Now().After(until) {
			t.Fatal("no send-time authorization check")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(right.out) != 0 {
		t.Fatal("queued packet escaped revocation")
	}
	// Failure of either segment closes the paired segment as well. There is no
	// host endpoint into which a failed route can fall through.
	right.Close()
	for range 2 {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("paired workers leaked")
		}
	}
	if h.Ready("path") {
		t.Fatal("closed path still ready")
	}
}
func TestTransitRejectsUnsolicitedReturnAndCrossPath(t *testing.T) {
	h := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := newMemoryEndpoint(), newMemoryEndpoint()
	done := make(chan error, 2)
	g := func() *packet.NativeGuard { return packet.NewNativeGuard(func(packet.NativeFlow) error { return nil }) }
	go func() { done <- h.Join(ctx, "path", 0, Leg{a, g()}, qos.Config{}) }()
	go func() { done <- h.Join(ctx, "path", 1, Leg{b, g()}, qos.Config{}) }()
	for until := time.Now().Add(time.Second); !h.Ready("path"); {
		if time.Now().After(until) {
			t.Fatal("pair not ready")
		}
		time.Sleep(time.Millisecond)
	}
	b.in <- datagram("10.0.0.2", "10.0.0.1", 8080, 42000)
	for until := time.Now().Add(time.Second); h.Snapshot("path").Denied == 0; {
		if time.Now().After(until) {
			t.Fatal("unsolicited return accepted")
		}
		time.Sleep(time.Millisecond)
	}
	if len(a.out) != 0 {
		t.Fatal("return association bypass")
	}
	if h.Ready("other") {
		t.Fatal("cross-path lookup")
	}
	cancel()
	for range 2 {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("cancellation leaked")
		}
	}
}
