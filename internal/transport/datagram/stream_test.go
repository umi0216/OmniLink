package datagram

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestFramedDatagramBoundariesAndEmptyMessage(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	left, right := OverStream(a), OverStream(b)
	data := [][]byte{{}, []byte("one"), bytes.Repeat([]byte{7}, MaxPayload), []byte("last")}
	done := make(chan error, 1)
	go func() {
		for _, v := range data {
			if _, e := left.Write(v); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	buf := make([]byte, MaxPayload)
	right.SetDeadline(time.Now().Add(time.Second))
	for _, want := range data {
		n, e := right.Read(buf)
		if e != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("message changed: n=%d error=%v", n, e)
		}
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
func TestFramingRejectsOversizeAndTruncation(t *testing.T) {
	for _, size := range []int{MaxPayload + 1, 9} {
		a, b := net.Pipe()
		left := OverStream(a)
		go func() { defer b.Close(); var h [2]byte; binary.BigEndian.PutUint16(h[:], uint16(size)); b.Write(h[:]) }()
		if _, e := left.Read(make([]byte, 8)); e == nil {
			t.Fatal("invalid frame accepted")
		}
		a.Close()
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, e := OverStream(a).Write(make([]byte, MaxPayload+1)); e == nil {
		t.Fatal("oversized write accepted")
	}
}
func TestBridgeCancellationClosesBothDirections(t *testing.T) {
	a, aa := net.Pipe()
	b, bb := net.Pipe()
	defer aa.Close()
	defer bb.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Bridge(ctx, OverStream(a), OverStream(b)); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled bridge stuck")
	}
	if _, e := aa.Write([]byte{0}); e != io.ErrClosedPipe {
		t.Fatalf("endpoint remains open: %v", e)
	}
}
