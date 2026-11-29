package egress

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
)

func TestPacketExitTCPUDPAndPrivateDenied(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dev, network, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("198.18.88.2")}, nil, 1200)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	dialed := make(chan string, 10)
	dial := func(ctx context.Context, proto, address string) (net.Conn, error) {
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
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServePacketNetwork(ctx, b, model.Service{Kind: "network-exit", Name: "test", Hosts: []string{"*"}, Ports: []uint16{443, 53}}, dial)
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
