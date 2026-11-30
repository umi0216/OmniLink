//go:build linux

package httpx

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestControlTCPNegotiatesBoundInBothDirections(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	tr := ControlTransport()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	a, err := tr.DialContext(ctx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b := <-accepted
	defer b.Close()
	for _, c := range []net.Conn{a, b} {
		raw, err := c.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var mss int
		var e error
		raw.Control(func(fd uintptr) { mss, e = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG) })
		if e != nil || mss < 536 || mss > 1200 {
			t.Fatalf("negotiated MSS %d: %v", mss, e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
	}
	// The segment bound does not truncate snapshots or require callers to split them.
	payload := make([]byte, 128<<10)
	sent := make(chan error, 1)
	go func() { _, err := a.Write(payload); sent <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}
