//go:build linux

package ipsec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"stunturn/internal/transport/packet"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "-role" && os.Args[2] == "ipsec-worker" {
		if e := RunWorker(context.Background()); e != nil {
			os.Stderr.WriteString(e.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func privateNamespaces() bool {
	for _, kind := range []string{"net", "mnt"} {
		a, e := os.Readlink("/proc/self/ns/" + kind)
		b, f := os.Readlink("/proc/1/ns/" + kind)
		if f != nil {
			b = os.Getenv("OMNILINK_IPSEC_TEST_PARENT_" + kind)
		}
		if e != nil || b == "" || a == b {
			return false
		}
	}
	return true
}
func kernelIPsec(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getenv("OMNILINK_IPSEC_KERNEL_TEST") != "1" {
		t.Skip("isolated root IPsec acceptance")
	}
	if !privateNamespaces() {
		t.Fatal("run kernel acceptance inside unshare -nm")
	}
	if !Available() {
		t.Fatal("IPsec dependencies unavailable")
	}
}
func secretHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	return hex.EncodeToString(b)
}
func ipsecTestPacket(src, dst string) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	b := make([]byte, MTU)
	h := 20
	if s.Is6() {
		h = 40
		b[0] = 0x60
		b[6] = 17
		b[7] = 64
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		copy(b[8:24], s.AsSlice())
		copy(b[24:40], d.AsSlice())
	} else {
		b[0] = 0x45
		b[8] = 64
		b[9] = 17
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		copy(b[12:16], s.AsSlice())
		copy(b[16:20], d.AsSlice())
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	}
	binary.BigEndian.PutUint16(b[h:h+2], 42000)
	binary.BigEndian.PutUint16(b[h+2:h+4], 8080)
	binary.BigEndian.PutUint16(b[h+4:h+6], uint16(len(b)-h))
	copy(b[h+8:], []byte("owned-IPsec-business"))
	binary.BigEndian.PutUint16(b[h+6:h+8], packet.TransportChecksum(b, h))
	return b
}
func TestKernelIPsecDualStackLeaseAndIsolation(t *testing.T) {
	kernelIPsec(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	m := NewManager(ctx)
	defer m.Close()
	a := testSpec()
	a.LocalID = secretHex(t)
	a.RemoteID = secretHex(t)
	a.Secret = secretHex(t)
	a.Initiator = true
	b := a
	b.LocalID, b.RemoteID = a.RemoteID, a.LocalID
	b.LocalPrefixes, b.RemotePrefixes = a.RemotePrefixes, a.LocalPrefixes
	b.Initiator = false
	left, e := m.Start(a, time.Now().Add(MaxLease))
	if e != nil {
		t.Fatal(e)
	}
	defer left.Close()
	right, e := m.Start(b, time.Now().Add(MaxLease))
	if e != nil {
		t.Fatal(e)
	}
	defer right.Close()
	var pumps sync.WaitGroup
	var capturedMu sync.Mutex
	captured := map[net.Conn][]byte{}
	bridge := func(dst, src net.Conn) {
		defer pumps.Done()
		data := make([]byte, MaxDatagram+1)
		for {
			n, e := src.Read(data)
			if e != nil {
				return
			}
			if n > MaxDatagram || bytes.Contains(data[:n], []byte("owned-IPsec-business")) {
				t.Error("IPsec carrier leak/oversize")
				cancel()
				return
			}
			if n > 8 && binary.BigEndian.Uint32(data[:4]) != 0 {
				capturedMu.Lock()
				captured[src] = append([]byte(nil), data[:n]...)
				capturedMu.Unlock()
			}
			if _, e = dst.Write(data[:n]); e != nil {
				return
			}
		}
	}
	pumps.Add(2)
	go bridge(left.Wire, right.Wire)
	go bridge(right.Wire, left.Wire)
	defer func() { left.Close(); right.Close(); pumps.Wait() }()
	heartbeat, stopHeartbeat := context.WithCancel(ctx)
	defer stopHeartbeat()
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-heartbeat.Done():
				return
			case <-tick.C:
				for _, s := range []*Session{left, right} {
					_ = s.Renew(time.Now().Add(MaxLease))
				}
			}
		}
	}()
	defer func() { stopHeartbeat(); <-heartbeatDone }()
	for _, s := range []*Session{left, right} {
		select {
		case e := <-s.Ready():
			if e != nil {
				s.Close()
				log := s.cmd.Stderr.(*boundedLog)
				log.mu.Lock()
				detail := string(log.bytes)
				log.mu.Unlock()
				t.Fatalf("%v: %s", e, detail)
			}
		case <-ctx.Done():
			t.Fatal("IPsec readiness timeout")
		}
	}
	for _, s := range []*Session{left, right} {
		if e := s.Renew(time.Now().Add(MaxLease)); e != nil {
			t.Fatal(e)
		}
	}
	for _, pair := range [][2]string{{"10.42.1.7", "10.42.2.9"}, {"10.42.1.18", "10.42.2.21"}, {"fd42:1::1", "fd42:2::2"}} {
		for direction := 0; direction < 2; direction++ {
			src, dst := left, right
			ips := pair
			if direction == 1 {
				src, dst = right, left
				ips = [2]string{pair[1], pair[0]}
			}
			p := ipsecTestPacket(ips[0], ips[1])
			src.Packets.SetWriteDeadline(time.Now().Add(3 * time.Second))
			dst.Packets.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, e = src.Packets.Write(p); e != nil {
				t.Fatal(e)
			}
			out := make([]byte, MTU+1)
			n, e := dst.Packets.Read(out)
			if e != nil {
				t.Fatal(e)
			}
			out = out[:n]
			offset, hop := 12, 8
			if p[0]>>4 == 6 {
				offset, hop = 8, 7
			}
			if len(out) != len(p) || !bytes.Equal(p[offset:], out[offset:]) || out[hop] != 62 {
				t.Fatal("IPsec changed original addresses/payload or routing hops")
			}
		}
	}
	// Replay authenticated ESP ciphertext: the kernel must reject its old sequence.
	capturedMu.Lock()
	replay := append([]byte(nil), captured[right.Wire]...)
	capturedMu.Unlock()
	if len(replay) == 0 {
		t.Fatal("no ESP observed")
	}
	left.Packets.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, e = left.Wire.Write(replay); e != nil {
		t.Fatal(e)
	}
	probe := make([]byte, MTU+1)
	if _, e = left.Packets.Read(probe); e == nil {
		t.Fatal("replayed ESP delivered")
	} else if timeout, ok := e.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(e)
	}
	// Bypass the application-side filter and verify the executor's own boundary.
	for _, ips := range [][2]string{{"10.42.9.1", "10.42.2.9"}, {"10.42.1.7", "10.42.9.2"}, {"fd42:9::1", "fd42:2::2"}} {
		right.Packets.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if _, e = left.Packets.Write(ipsecTestPacket(ips[0], ips[1])); e != nil {
			t.Fatal(e)
		}
		if _, e = right.Packets.Read(probe); e == nil {
			t.Fatal("forged IP scope delivered")
		} else if timeout, ok := e.(net.Error); !ok || !timeout.Timeout() {
			t.Fatal(e)
		}
	}
	// An explicit empty lease retires the process, IPC and private namespace.
	if e := left.Renew(time.Time{}); e != nil {
		t.Fatal(e)
	}
	select {
	case <-left.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("revoked IPsec process retained")
	}
	if e := left.Renew(time.Now().Add(MaxLease)); e == nil {
		t.Fatal("closed IPsec session renewed")
	}
	right.Close()
	for end := time.Now().Add(time.Second); m.Count() != 0; {
		if time.Now().After(end) {
			t.Fatal("session budget not released")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestKernelIPsecIPCAndExpiry(t *testing.T) {
	kernelIPsec(t)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	m := NewManager(ctx)
	defer m.Close()
	socket := filepath.Join(t.TempDir(), "broker.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	var handlers sync.WaitGroup
	server := &http.Server{Handler: http.StripPrefix("/ipsec", Handler(ctx, m, &handlers))}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	defer func() { cancel(); server.Close(); m.Close(); handlers.Wait(); <-done }()
	if !Check(ctx, socket) {
		t.Fatal("manager unavailable")
	}
	a := testSpec()
	a.LocalID = secretHex(t)
	a.RemoteID = secretHex(t)
	a.Secret = secretHex(t)
	a.Initiator = true
	b := a
	b.LocalID, b.RemoteID = a.RemoteID, a.LocalID
	b.LocalPrefixes, b.RemotePrefixes = a.RemotePrefixes, a.LocalPrefixes
	b.Initiator = false
	leftWire, rightWire, e := socketPair()
	if e != nil {
		t.Fatal(e)
	}
	rightConn, e := net.FileConn(rightWire)
	rightWire.Close()
	if e != nil {
		t.Fatal(e)
	}
	defer leftWire.Close()
	defer rightConn.Close()
	expiry := time.Now().Add(8 * time.Second)
	lease := func() (time.Time, error) { return expiry, nil }
	type result struct {
		c *Client
		e error
	}
	results := make(chan result, 2)
	for i, spec := range []Spec{a, b} {
		wire := leftWire
		if i == 1 {
			wire = rightConn
		}
		go func() { c, e := Dial(ctx, ctx, socket, spec, wire, lease); results <- result{c, e} }()
	}
	x, y := <-results, <-results
	for _, r := range []result{x, y} {
		if r.e != nil {
			t.Fatal(r.e)
		}
		defer r.c.Close()
	}
	// Either client can send one valid source set; identify its original side by
	// sending both directions and requiring exactly one authorized packet each.
	for _, c := range []*Client{x.c, y.c} {
		for _, p := range [][]byte{ipsecTestPacket("10.42.1.7", "10.42.2.9"), ipsecTestPacket("10.42.2.9", "10.42.1.7")} {
			if e = c.WritePacket(ctx, p); e != nil {
				t.Fatal(e)
			}
		}
	}
	for _, c := range []*Client{x.c, y.c} {
		read, stop := context.WithTimeout(ctx, 2*time.Second)
		p, e := c.ReadPacket(read)
		stop()
		if e != nil || !strings.Contains(string(p), "owned-IPsec-business") {
			t.Fatalf("IPC business: %v", e)
		}
	}
	for _, c := range []*Client{x.c, y.c} {
		select {
		case <-c.ctx.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("expired authority kept IPC session alive")
		}
	}
	for end := time.Now().Add(2 * time.Second); m.Count() != 0; {
		if time.Now().After(end) {
			t.Fatal("expired worker retained")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestKernelIPsecCapacityAndWrongCredential(t *testing.T) {
	kernelIPsec(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m := NewManager(ctx)
	defer m.Close()
	a := testSpec()
	a.LocalID = secretHex(t)
	a.RemoteID = secretHex(t)
	a.Secret = secretHex(t)
	a.Initiator = true
	b := a
	b.LocalID, b.RemoteID = a.RemoteID, a.LocalID
	b.LocalPrefixes, b.RemotePrefixes = a.RemotePrefixes, a.LocalPrefixes
	b.Secret = secretHex(t)
	b.Initiator = false
	left, e := m.Start(a, time.Now().Add(4*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer left.Close()
	right, e := m.Start(b, time.Now().Add(4*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer right.Close()
	var wg sync.WaitGroup
	for _, pair := range [][2]net.Conn{{left.Wire, right.Wire}, {right.Wire, left.Wire}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, MaxDatagram+1)
			for {
				n, e := pair[0].Read(buf)
				if e != nil {
					return
				}
				if _, e = pair[1].Write(buf[:n]); e != nil {
					return
				}
			}
		}()
	}
	defer func() { left.Close(); right.Close(); wg.Wait() }()
	for _, s := range []*Session{left, right} {
		select {
		case e := <-s.Ready():
			if e == nil {
				t.Fatal("wrong IKE credential admitted")
			}
		case <-ctx.Done():
			t.Fatal("wrong credential did not fail within lease")
		}
	}
	left.Close()
	right.Close()
	// Capacity includes handshaking workers, not just admitted associations.
	for end := time.Now().Add(time.Second); m.Count() != 0; {
		if time.Now().After(end) {
			t.Fatal("failed sessions retained")
		}
		time.Sleep(time.Millisecond)
	}
	var sessions []*Session
	for range MaxSessions {
		s, e := m.Start(a, time.Now().Add(MaxLease))
		if e != nil {
			t.Fatal(e)
		}
		sessions = append(sessions, s)
	}
	if _, e := m.Start(a, time.Now().Add(MaxLease)); e == nil {
		t.Fatal("session budget exceeded")
	}
	for _, s := range sessions {
		s.Close()
	}
}
