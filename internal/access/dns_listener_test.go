package access

import (
	"net"
	"stunturn/internal/model"
	"testing"
	"time"
)

func dnsListenerSession(t *testing.T) *Session {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return &Session{Spec: model.AccessSpec{Mode: "dns", Protocol: "tcp", Listen: addr, DNS: &model.DNSAccess{Upstream: "8.8.8.8:53"}}}
}
func TestDNSListenersBothFamiliesAndCleanup(t *testing.T) {
	s := dnsListenerSession(t)
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	u, err := s.ListenDNSPacket()
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	for _, address := range dnsListenAddresses(s.Spec.Listen) {
		c, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		accepted.Close()
		c, err = net.DialTimeout("udp", address, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("question"))
		for _, p := range u.listeners {
			if p.LocalAddr().String() == address {
				p.SetReadDeadline(time.Now().Add(time.Second))
				b := make([]byte, 32)
				if n, _, e := p.ReadFrom(b); e != nil || string(b[:n]) != "question" {
					t.Fatal(n, e)
				}
			}
		}
		c.Close()
	}
	l.Close()
	u.Close()
	// A blocked Accept and both family sockets are released by shutdown.
	if _, err = l.Accept(); err == nil {
		t.Fatal("accept after shutdown")
	}
	for _, address := range dnsListenAddresses(s.Spec.Listen) {
		p, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatal(err)
		}
		p.Close()
		x, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		x.Close()
	}
}
func TestDNSIPv6CollisionReleasesIPv4(t *testing.T) {
	s := dnsListenerSession(t)
	addresses := dnsListenAddresses(s.Spec.Listen)
	busy, err := net.Listen("tcp6", addresses[1])
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if l, err := s.Listen(); err == nil {
		l.Close()
		t.Fatal("partial readiness")
	}
	l, err := net.Listen("tcp4", addresses[0])
	if err != nil {
		t.Fatal("leaked partial socket", err)
	}
	l.Close()
	u, err := net.ListenPacket("udp6", addresses[1])
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if p, err := s.ListenDNSPacket(); err == nil {
		p.Close()
		t.Fatal("partial UDP readiness")
	}
	p, err := net.ListenPacket("udp4", addresses[0])
	if err != nil {
		t.Fatal("leaked UDP socket", err)
	}
	p.Close()
}
