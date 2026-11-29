package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
)

func TestPacketExitTCPUDPAndPrivateDenied(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dev, network, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.40.0.2"), netip.MustParseAddr("10.40.0.3"), netip.MustParseAddr("10.40.0.4")}, nil, 1200)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	dialed := make(chan string, 10)
	dial := func(_ context.Context, proto, address string) (net.Conn, error) {
		dialed <- proto + ":" + address
		x, y := net.Pipe()
		go func() {
			defer y.Close()
			stop := context.AfterFunc(ctx, func() { y.Close() })
			defer stop()
			buf := make([]byte, 2048)
			for {
				n, e := y.Read(buf)
				if e != nil {
					return
				}
				if _, e = y.Write(buf[:n]); e != nil {
					return
				}
			}
		}()
		return x, nil
	}
	initial := model.Service{Enabled: true, Kind: "network-exit", Name: "test", Hosts: []string{"*"}, Ports: []uint16{443, 53}}
	var current atomic.Pointer[model.Service]
	current.Store(&initial)
	policy := &Enforcer{Budget: NewBudget(), Current: func() ([]model.Service, error) { return []model.Service{*current.Load()}, nil }}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServePackets(ctx, packet.NewStream(b), func(source netip.Addr) error {
			if source != netip.MustParseAddr("10.40.0.2") && source != netip.MustParseAddr("10.40.0.3") {
				return errors.New("source denied")
			}
			return nil
		}, policy, dial)
	}()
	defer func() { cancel(); a.Close(); <-done }()
	go func() {
		buf := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			_, e := dev.Read(buf, sizes, 0)
			if e != nil {
				return
			}
			if packet.Write(a, buf[0][:sizes[0]]) != nil {
				return
			}
		}
	}()
	go func() {
		for {
			packet, e := packet.Read(a)
			if e != nil {
				return
			}
			_, _ = dev.Write([][]byte{packet}, 0)
		}
	}()
	check, cancelCheck := context.WithTimeout(ctx, 5*time.Second)
	defer cancelCheck()
	tcpConn, err := network.DialContextTCPAddrPort(check, netip.MustParseAddrPort("8.8.8.8:443"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	tcpConn.SetDeadline(time.Now().Add(3 * time.Second))
	tcpConn.Write([]byte("tcp-payload"))
	buf := make([]byte, 11)
	if _, err := io.ReadFull(tcpConn, buf); err != nil || string(buf) != "tcp-payload" {
		t.Fatal(err, string(buf))
	}
	udpConn, err := network.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("1.1.1.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(3 * time.Second))
	udpConn.Write([]byte("dns-test"))
	n, err := udpConn.Read(buf)
	if err != nil || string(buf[:n]) != "dns-test" {
		t.Fatal(err, string(buf[:n]))
	}
	for i := 0; i < 2; i++ {
		select {
		case <-dialed:
		case <-time.After(time.Second):
			t.Fatal("missing exit socket")
		}
	}
	// One authenticated packet session carries two sources without rewriting.
	for _, source := range []string{"10.40.0.2:3456", "10.40.0.3:3456"} {
		c, err := network.DialUDPAddrPort(netip.MustParseAddrPort(source), netip.MustParseAddrPort("1.1.1.1:53"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte(source))
		reply := make([]byte, 64)
		n, err := c.Read(reply)
		if err != nil || string(reply[:n]) != source {
			t.Fatal("multi-source return path", source, err)
		}
		select {
		case <-dialed:
		case <-time.After(time.Second):
			t.Fatal("missing source socket")
		}
	}
	forged, err := network.DialUDPAddrPort(netip.MustParseAddrPort("10.40.0.4:3456"), netip.MustParseAddrPort("1.1.1.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	forged.Write([]byte("spoof"))
	forged.Close()
	select {
	case address := <-dialed:
		t.Fatal("spoofed source dialed", address)
	case <-time.After(100 * time.Millisecond):
	}
	// A live UDP association must not bypass a tightened port policy.
	tightened := initial
	tightened.Ports = []uint16{443}
	current.Store(&tightened)
	udpConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	udpConn.Write([]byte("must-not-echo"))
	if _, err := udpConn.Read(buf); err == nil {
		t.Fatal("existing UDP flow bypassed changed policy")
	}
	current.Store(&initial)
	forbidden, err := network.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("127.0.0.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	forbidden.Write([]byte("blocked"))
	forbidden.Close()
	select {
	case address := <-dialed:
		t.Fatal("private target dialed", address)
	case <-time.After(150 * time.Millisecond):
	}
}
