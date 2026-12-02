package access

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestSOCKSUDPAssociationBindingAndLifetime(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			echo, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if e != nil {
				if host == "::1" {
					t.Skip(e)
				}
				t.Fatal(e)
			}
			defer echo.Close()
			go func() {
				b := make([]byte, 65535)
				for {
					n, a, e := echo.ReadFromUDP(b)
					if e != nil {
						return
					}
					echo.WriteToUDP(b[:n], a)
				}
			}()
			l, e := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			var dials atomic.Int32
			go func() {
				defer close(done)
				c, e := l.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				ServeDatagramProxy(ctx, c, func(ctx context.Context, address string) (net.Conn, error) {
					dials.Add(1)
					return (&net.Dialer{}).DialContext(ctx, "udp", address)
				})
			}()
			c, e := net.Dial("tcp", l.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			c.Write([]byte{5, 1, 0})
			var greet [2]byte
			if _, e = io.ReadFull(c, greet[:]); e != nil || greet != [2]byte{5, 0} {
				t.Fatal("greeting", e)
			}
			u, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if e != nil {
				t.Fatal(e)
			}
			defer u.Close()
			request, _ := socksAddress(u.LocalAddr().String())
			c.Write(append([]byte{5, 3, 0}, request...))
			var reply [4]byte
			if _, e = io.ReadFull(c, reply[:]); e != nil || reply[1] != 0 {
				t.Fatal("associate", e)
			}
			bound, e := readSOCKSAddress(c, reply[3])
			if e != nil {
				t.Fatal(e)
			}
			remote, e := net.ResolveUDPAddr("udp", bound)
			if e != nil {
				t.Fatal(e)
			}
			target, _ := socksAddress(echo.LocalAddr().String())
			frame := append([]byte{0, 0, 0}, target...)
			frame = append(frame, []byte("message")...)
			impostor, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if e != nil {
				t.Fatal(e)
			}
			defer impostor.Close()
			impostor.WriteToUDP(frame, remote)
			impostor.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
			if _, _, e = impostor.ReadFromUDP(make([]byte, 128)); e == nil {
				t.Fatal("unbound client accepted")
			}
			fragmented := bytes.Clone(frame)
			fragmented[2] = 1
			u.WriteToUDP(fragmented, remote)
			u.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
			if _, _, e = u.ReadFromUDP(make([]byte, 128)); e == nil {
				t.Fatal("fragmented SOCKS datagram accepted")
			}
			if dials.Load() != 0 {
				t.Fatal("invalid sender opened target")
			}
			for _, payload := range [][]byte{[]byte("message"), {}} {
				frame = append(append([]byte{0, 0, 0}, target...), payload...)
				u.WriteToUDP(frame, remote)
				u.SetReadDeadline(time.Now().Add(time.Second))
				b := make([]byte, 128)
				n, _, e := u.ReadFromUDP(b)
				if e != nil || !bytes.Equal(b[:n], frame) {
					t.Fatal("message changed", e)
				}
			}
			if dials.Load() != 1 {
				t.Fatal("UDP target association not reused")
			}
			c.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("TCP close left UDP association alive")
			}
		})
	}
}
