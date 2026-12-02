package connectivity

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
)

type rawPacketUDP struct {
	net.PacketConn
	peer      net.Addr
	mu        sync.Mutex
	largest   int
	leaked    bool
	dropAbove int
}

func (c *rawPacketUDP) Read(b []byte) (int, error) { n, _, e := c.ReadFrom(b); return n, e }
func (c *rawPacketUDP) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.largest = max(c.largest, len(b))
	c.leaked = c.leaked || bytes.Contains(b, []byte("original-application-packet"))
	c.mu.Unlock()
	if c.dropAbove > 0 && len(b) > c.dropAbove {
		return len(b), nil
	}
	if len(b) > 1312 {
		return 0, io.ErrShortBuffer
	}
	return c.WriteTo(b, c.peer)
}
func rawBusinessPacket(src, dst string, size int) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	p := make([]byte, size)
	offset := 20
	if s.Is6() {
		offset = 40
		p[0] = 0x60
		p[6] = 17
		p[7] = 64
		binary.BigEndian.PutUint16(p[4:6], uint16(size-40))
		copy(p[8:24], s.AsSlice())
		copy(p[24:40], d.AsSlice())
	} else {
		p[0] = 0x45
		p[8] = 64
		p[9] = 17
		binary.BigEndian.PutUint16(p[2:4], uint16(size))
		copy(p[12:16], s.AsSlice())
		copy(p[16:20], d.AsSlice())
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
		}
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	}
	binary.BigEndian.PutUint16(p[offset:offset+2], 42000)
	binary.BigEndian.PutUint16(p[offset+2:offset+4], 8080)
	binary.BigEndian.PutUint16(p[offset+4:offset+6], uint16(size-offset))
	copy(p[offset+8:], []byte("original-application-packet"))
	binary.BigEndian.PutUint16(p[offset+6:offset+8], packet.TransportChecksum(p, offset))
	return p
}
func TestPacketWireGuardOriginalDualStackMultipleSources(t *testing.T) {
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
	ca, cb := &rawPacketUDP{PacketConn: a, peer: b.LocalAddr()}, &rawPacketUDP{PacketConn: b, peer: a.LocalAddr()}
	ka, _ := NewKey()
	kb, _ := NewKey()
	as, bs := []string{"10.60.1.0/24", "fd42:60:1::/64"}, []string{"10.60.2.0/24", "fd42:60:2::/64"}
	wa, err := NewPacketWireGuard(ca, ka, kb.Public(), as, bs)
	if err != nil {
		t.Fatal(err)
	}
	defer wa.Close()
	wb, err := NewPacketWireGuard(cb, kb, ka.Public(), bs, as)
	if err != nil {
		t.Fatal(err)
	}
	defer wb.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { wa.Close(); wb.Close() })
	defer stop()
	if err = wa.WaitHandshake(ctx); err != nil {
		t.Fatal(err)
	}
	if err = wb.WaitHandshake(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = wa.Probe(ctx); err != nil {
		t.Fatal("full-size path admission", err)
	}
	if _, err = wb.Probe(ctx); err != nil {
		t.Fatal("reverse path admission", err)
	}
	if len(wa.packets.inbound) != 0 || len(wb.packets.inbound) != 0 {
		t.Fatal("transport control entered business endpoint")
	}
	for _, pair := range [][2]string{{"10.60.1.2", "10.60.2.2"}, {"10.60.1.3", "10.60.2.3"}, {"fd42:60:1::2", "fd42:60:2::2"}, {"fd42:60:1::3", "fd42:60:2::3"}} {
		p := rawBusinessPacket(pair[0], pair[1], 1280)
		if err = wa.WritePacket(p); err != nil {
			t.Fatal(err)
		}
		got, err := wb.ReadPacket()
		if err != nil || !bytes.Equal(got, p) {
			t.Fatal("packet modified", err, len(got))
		}
		reply := rawBusinessPacket(pair[1], pair[0], 1280)
		if err = wb.WritePacket(reply); err != nil {
			t.Fatal(err)
		}
		got, err = wa.ReadPacket()
		if err != nil || !bytes.Equal(got, reply) {
			t.Fatal("return packet modified", err)
		}
	}
	for _, p := range [][]byte{rawBusinessPacket("10.60.9.2", "10.60.2.2", 128), rawBusinessPacket("10.60.1.2", "10.60.9.2", 128), rawBusinessPacket("10.60.1.2", "10.60.2.2", 1281), make([]byte, 20)} {
		if wa.WritePacket(p) == nil {
			t.Fatal("invalid packet entered tunnel")
		}
	}
	for _, c := range []*rawPacketUDP{ca, cb} {
		c.mu.Lock()
		if c.leaked || c.largest != 1312 {
			t.Error("native encrypted packet boundary", c.leaked, c.largest)
		}
		c.mu.Unlock()
	}
	wa.Close()
	if _, err = wa.ReadPacket(); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
}
func TestPacketWireGuardRejectsInvalidIdentityAndOwnership(t *testing.T) {
	key, _ := NewKey()
	peer, _ := NewKey()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	for _, c := range []struct {
		key          *Key
		remote       string
		local, peers []string
	}{
		{nil, peer.Public(), []string{"10.60.1.0/24"}, []string{"10.60.2.0/24"}},
		{key, string(bytes.Repeat([]byte("0"), 64)), []string{"10.60.1.0/24"}, []string{"10.60.2.0/24"}},
		{key, peer.Public(), []string{"10.60.1.0/24"}, []string{"10.60.1.2/32"}},
		{key, peer.Public(), nil, []string{"10.60.2.0/24"}},
		{key, peer.Public(), []string{"10.60.1.0/24"}, []string{"0.0.0.0/0"}},
	} {
		if w, err := NewPacketWireGuard(a, c.key, c.remote, c.local, c.peers); err == nil {
			w.Close()
			t.Fatal("invalid packet transport accepted")
		}
	}
}
func TestPacketWireGuardQueuesCloseAndDecryptedScope(t *testing.T) {
	local, _ := model.ParseSourceSet([]string{"10.60.1.0/24"})
	remote, _ := model.ParseSourceSet([]string{"10.60.2.0/24"})
	n := newPacketTUN(local, remote)
	bad := rawBusinessPacket("10.60.9.2", "10.60.1.2", 128)
	if _, err := n.Write([][]byte{bad}, 0); err != nil || len(n.inbound) != 0 {
		t.Fatal("forged remote source delivered", err)
	}
	bad = rawBusinessPacket("10.60.2.2", "10.60.9.2", 128)
	n.Write([][]byte{bad}, 0)
	if len(n.inbound) != 0 {
		t.Fatal("foreign destination delivered")
	}
	p := rawBusinessPacket("10.60.2.2", "10.60.1.2", 128)
	for i := 0; i < 64; i++ {
		n.Write([][]byte{p}, 0)
	}
	done := make(chan error, 1)
	go func() { _, err := n.Write([][]byte{p}, 0); done <- err }()
	n.Close()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("decrypted writer leaked")
	}
	if _, err := n.Read([][]byte{make([]byte, 1400)}, make([]int, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
}

func TestPacketWireGuardHandshakeDoesNotProveFullSizePath(t *testing.T) {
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
	ca := &rawPacketUDP{PacketConn: a, peer: b.LocalAddr(), dropAbove: 1200}
	cb := &rawPacketUDP{PacketConn: b, peer: a.LocalAddr(), dropAbove: 1200}
	wa, err := NewPacketWireGuard(ca, ka, kb.Public(), []string{"10.61.1.2/32"}, []string{"10.61.2.2/32"})
	if err != nil {
		t.Fatal(err)
	}
	defer wa.Close()
	wb, err := NewPacketWireGuard(cb, kb, ka.Public(), []string{"10.61.2.2/32"}, []string{"10.61.1.2/32"})
	if err != nil {
		t.Fatal(err)
	}
	defer wb.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err = wa.WaitHandshake(ctx); err != nil {
		t.Fatal(err)
	}
	probe, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	if _, err = wa.Probe(probe); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("small handshake admitted insufficient path MTU", err)
	}
	if len(wa.packets.inbound) != 0 || len(wb.packets.inbound) != 0 {
		t.Fatal("control packets exposed")
	}
}

// dropCarrier changes delivery size without an ICMP error, as a silent path
// black hole does. It leaves WireGuard authentication and IP bytes untouched.
type dropCarrier struct {
	net.PacketConn
	peer  net.Addr
	limit atomic.Int64
}

func (c *dropCarrier) Read(b []byte) (int, error) { n, _, e := c.ReadFrom(b); return n, e }
func (c *dropCarrier) Write(b []byte) (int, error) {
	if len(b) > int(c.limit.Load()) {
		return len(b), nil
	}
	return c.WriteTo(b, c.peer)
}
func TestPacketWireGuardAdaptiveMTUBlackHoleAndRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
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
	ca, cb := &dropCarrier{PacketConn: a, peer: b.LocalAddr()}, &dropCarrier{PacketConn: b, peer: a.LocalAddr()}
	ca.limit.Store(1400)
	cb.limit.Store(1400)
	ka, _ := NewKey()
	kb, _ := NewKey()
	var denied atomic.Bool
	auth := func() error {
		if denied.Load() {
			return errors.New("revoked")
		}
		return nil
	}
	options := PacketWireGuardOptions{Context: ctx, Session: "authenticated-plan-revision", Authorize: auth}
	as, bs := []string{"10.60.1.0/24", "fd42:60:1::/64"}, []string{"10.60.2.0/24", "fd42:60:2::/64"}
	wa, e := NewPacketWireGuard(ca, ka, kb.Public(), as, bs, options)
	if e != nil {
		t.Fatal(e)
	}
	defer wa.Close()
	wb, e := NewPacketWireGuard(cb, kb, ka.Public(), bs, as, options)
	if e != nil {
		t.Fatal(e)
	}
	defer wb.Close()
	stop := context.AfterFunc(ctx, func() { wa.Close(); wb.Close() })
	defer stop()
	if e = wa.WaitHandshake(ctx); e != nil {
		t.Fatal(e)
	}
	if e = wb.WaitHandshake(ctx); e != nil {
		t.Fatal(e)
	}
	wait := func(f func() bool) {
		t.Helper()
		for !f() {
			select {
			case <-ctx.Done():
				t.Fatal("MTU failed to converge")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	wait(func() bool { return wa.AdaptiveMTU().PayloadMTU == 1400 && wb.AdaptiveMTU().PayloadMTU == 1400 })
	ca.limit.Store(600)
	cb.limit.Store(600)
	wait(func() bool { return wa.AdaptiveMTU().PayloadMTU <= 600 && wb.AdaptiveMTU().PayloadMTU <= 600 })
	for _, pair := range [][2]string{{"10.60.1.8", "10.60.2.9"}, {"fd42:60:1::8", "fd42:60:2::9"}} {
		p := rawBusinessPacket(pair[0], pair[1], 1280)
		if e = wa.WritePacket(p); e != nil {
			t.Fatal(e)
		}
		got, e := wb.ReadPacket()
		if e != nil || !bytes.Equal(got, p) {
			t.Fatal("changed inner packet", e)
		}
		p = rawBusinessPacket(pair[1], pair[0], 1280)
		if e = wb.WritePacket(p); e != nil {
			t.Fatal(e)
		}
		got, e = wa.ReadPacket()
		if e != nil || !bytes.Equal(got, p) {
			t.Fatal("changed return packet", e)
		}
	}
	if wa.AdaptiveMTU().Recoveries == 0 || wb.AdaptiveMTU().Recoveries == 0 {
		t.Fatal("missing black-hole observation")
	}
	if _, e = wa.Probe(ctx); e != nil {
		t.Fatal("full inner size no longer admitted", e)
	}
	denied.Store(true)
	// Revocation closes the authenticated carrier, including probes, independently
	// of the higher-level session cancellation and per-packet guard.
	wait(func() bool { return wa.adaptive.Snapshot().Recoveries > 0 })
	if _, e = wa.adaptive.Write([]byte("denied")); e == nil {
		t.Fatal("revoked carrier write")
	}
}
