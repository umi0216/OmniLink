package connectivity

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestPacketCarrierDeadlinesAndJoinedClose(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newPacketCarrier(a)
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, e := c.WriteTo([]byte("never"), carrierPeer); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal(e)
	}
	c.SetWriteDeadline(time.Time{})
	got := make(chan []byte, 1)
	go func() {
		p := make([]byte, 2)
		_, e := io.ReadFull(b, p)
		if e != nil {
			got <- nil
		} else {
			got <- p
		}
	}()
	if n, e := c.WriteTo([]byte("ok"), carrierPeer); n != 2 || e != nil {
		t.Fatal(n, e)
	}
	if string(<-got) != "ok" {
		t.Fatal("expired write escaped")
	}
	read := make(chan error, 1)
	go func() { _, _, e := c.ReadFrom(make([]byte, 100)); read <- e }()
	c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	select {
	case e := <-read:
		if !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("read deadline ignored")
	}
	c.SetReadDeadline(time.Time{})
	blocked := make(chan error, 1)
	go func() { _, e := c.WriteTo([]byte("blocked"), carrierPeer); blocked <- e }()
	time.Sleep(10 * time.Millisecond)
	c.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
	select {
	case e := <-blocked:
		if !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("write deadline ignored")
	}
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker leaked")
	}
	if _, e := c.WriteTo([]byte("closed"), carrierPeer); !errors.Is(e, net.ErrClosed) {
		t.Fatal(e)
	}
}
