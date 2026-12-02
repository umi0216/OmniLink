package datagram

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestListenerAssociationsReplyIsolationAndDeadlines(t *testing.T) {
	l, e := Listen("127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	peers := make([]net.Conn, 0, 2)
	accepted := make([]net.Conn, 0, 2)
	for i := range 2 {
		p, e := net.Dial("udp", l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		defer p.Close()
		peers = append(peers, p)
		p.Write([]byte{byte(i)})
		a, e := l.Accept()
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		accepted = append(accepted, a)
		a.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 2)
		n, e := a.Read(buf)
		if e != nil || n != 1 || buf[0] != byte(i) {
			t.Fatal("wrong association", e)
		}
	}
	for i, a := range accepted {
		a.Write([]byte{byte(i + 10)})
		peers[i].SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 8)
		n, e := peers[i].Read(buf)
		if e != nil || n != 1 || buf[0] != byte(i+10) {
			t.Fatal("reply reached wrong client", e)
		}
	}
	a := accepted[0]
	a.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { _, e := a.Read(make([]byte, 8)); done <- e }()
	a.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	select {
	case e := <-done:
		if !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline change did not interrupt read")
	}
	a.Close()
	peers[0].Write([]byte("new"))
	replacement, e := l.Accept()
	if e != nil || replacement == a {
		t.Fatal("association not replaced", e)
	}
	defer replacement.Close()
	l.Close()
	if _, e = l.Accept(); !errors.Is(e, net.ErrClosed) {
		t.Fatal("accept not stopped", e)
	}
}
func TestListenerBoundsAndCancellation(t *testing.T) {
	l, e := Listen("127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	for range 40 {
		p, e := net.Dial("udp", l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		defer p.Close()
		for range 20 {
			p.Write(make([]byte, 512))
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		l.mu.Lock()
		n := len(l.peers)
		l.mu.Unlock()
		if n == 32 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing associations", n)
		}
		time.Sleep(time.Millisecond)
	}
	l.mu.Lock()
	for _, a := range l.peers {
		a.mu.Lock()
		if len(a.queue) > 8 || a.queued > 256<<10 {
			t.Error("unbounded queue")
		}
		a.mu.Unlock()
	}
	l.mu.Unlock()
	a, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b, remote := net.Pipe()
	defer remote.Close()
	done := make(chan struct{})
	go func() { Bridge(ctx, a, OverStream(b)); close(done) }()
	cancel()
	l.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("association shutdown stuck")
	}
}
