package connectivity

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestTunnelCloseUnblocksReadAndDial(t *testing.T) {
	n, err := newTunnelNetwork(NodeIP, 1200)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	read := make(chan error, 1)
	dial := make(chan error, 1)
	go func() { _, e := n.Read([][]byte{make([]byte, 1500)}, make([]int, 1), 0); read <- e }()
	go func() {
		c, e := n.DialContextTCPAddrPort(context.Background(), netip.AddrPortFrom(GatewayIP, 9088))
		if c != nil {
			c.Close()
		}
		dial <- e
	}()
	// Consume the SYN before closing, so the test actually interrupts a dial
	// in flight instead of only testing operations started after shutdown.
	select {
	case err := <-read:
		if err != nil {
			t.Fatal("initial SYN", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dial did not emit SYN")
	}
	go func() {
		_, e := n.Read([][]byte{make([]byte, 1500)}, make([]int, 1), 0)
		read <- e
	}()
	closed := make(chan struct{})
	go func() { n.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("stack shutdown blocked")
	}
	// Both operations must terminate, including any queued retransmission.
	for _, done := range []chan error{read, dial} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("operation survived shutdown")
		}
	}
	if _, err = n.ListenTCPAddrPort(netip.AddrPortFrom(NodeIP, 9088)); !errors.Is(err, os.ErrClosed) {
		t.Fatal("endpoint created after close", err)
	}
	if _, err = n.Write([][]byte{{0x45}}, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatal("injection accepted after close", err)
	}
	if _, err = n.Read([][]byte{make([]byte, 1500)}, make([]int, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatal("read after close", err)
	}
}
