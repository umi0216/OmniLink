package connectivity

import (
	"context"
	"fmt"
	"golang.zx2c4.com/wireguard/device"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWireGuardRepeatedImmediateStartup(t *testing.T) {
	for round := 0; round < 50; round++ {
		func() {
			var mu sync.Mutex
			var messages []string
			logger := func(side string) *device.Logger {
				f := func(format string, args ...any) {
					mu.Lock()
					defer mu.Unlock()
					messages = append(messages, side+" "+fmt.Sprintf(format, args...))
					if len(messages) > 200 {
						messages = messages[1:]
					}
				}
				return &device.Logger{Verbosef: f, Errorf: f}
			}
			a, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			b, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer b.Close()
			ka, _ := NewKey()
			kb, _ := NewKey()
			wa, e := newWireGuard(&udpPeer{a, b.LocalAddr()}, ka, kb.Public(), true, logger("provider"))
			if e != nil {
				t.Fatal(e)
			}
			defer wa.Close()
			wb, e := newWireGuard(&udpPeer{b, a.LocalAddr()}, kb, ka.Public(), false, logger("consumer"))
			if e != nil {
				t.Fatal(e)
			}
			defer wb.Close()
			listener, e := wa.Net.ListenTCPAddrPort(netip.AddrPortFrom(GatewayIP, TunnelPort))
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			c, e := wb.Net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(GatewayIP, TunnelPort))
			if e != nil {
				mu.Lock()
				detail := strings.Join(messages, "\n")
				mu.Unlock()
				t.Fatalf("round %d: %v\n%s", round, e, detail)
			}
			c.Close()
		}()
	}
}

func TestPacketWireGuardSimultaneousPathAdmission(t *testing.T) {
	for round := 0; round < 50; round++ {
		func() {
			a, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			b, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer b.Close()
			ka, _ := NewKey()
			kb, _ := NewKey()
			wa, e := NewPacketWireGuard(&rawPacketUDP{PacketConn: a, peer: b.LocalAddr()}, ka, kb.Public(), []string{"10.42.1.1/32"}, []string{"10.42.1.2/32"})
			if e != nil {
				t.Fatal(e)
			}
			defer wa.Close()
			wb, e := NewPacketWireGuard(&rawPacketUDP{PacketConn: b, peer: a.LocalAddr()}, kb, ka.Public(), []string{"10.42.1.2/32"}, []string{"10.42.1.1/32"})
			if e != nil {
				t.Fatal(e)
			}
			defer wb.Close()
			if wa.initiator == wb.initiator {
				t.Fatal("initiator ambiguity")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			done := make(chan error, 2)
			go func() { _, e := wa.Probe(ctx); done <- e }()
			go func() { _, e := wb.Probe(ctx); done <- e }()
			for range 2 {
				if e := <-done; e != nil {
					t.Fatalf("round %d: %v", round, e)
				}
			}
		}()
	}
}
