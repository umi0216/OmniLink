package connectivity

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

type udpPeer struct {
	net.PacketConn
	peer net.Addr
}

func (c *udpPeer) Read(p []byte) (int, error) { n, _, err := c.ReadFrom(p); return n, err }
func (c *udpPeer) Write(p []byte) (int, error) {
	if len(p) > 1232 {
		return 0, io.ErrShortBuffer
	}
	return c.WriteTo(p, c.peer)
}
func TestWireGuardDatagramsLargeStream(t *testing.T) {
	a, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ka, _ := NewKey()
	kb, _ := NewKey()
	wa, err := NewWireGuard(&udpPeer{a, b.LocalAddr()}, ka, kb.Public(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer wa.Close()
	wb, err := NewWireGuard(&udpPeer{b, a.LocalAddr()}, kb, ka.Public(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer wb.Close()
	l, err := wa.Net.ListenTCPAddrPort(netip.AddrPortFrom(GatewayIP, TunnelPort))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := wb.Net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(GatewayIP, TunnelPort))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(8 * time.Second))
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	data := make([]byte, 512<<10)
	_, _ = rand.Read(data)
	done := make(chan error, 1)
	go func() { _, e := s.Write(data); done <- e }()
	out := make([]byte, len(data))
	n, err := io.ReadFull(c, out)
	if err != nil {
		t.Fatal("payload", n, err)
	}
	if !bytes.Equal(data, out) {
		t.Fatal("corruption")
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
