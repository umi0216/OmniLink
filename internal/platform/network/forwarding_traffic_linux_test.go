//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/platform/tun"
	"stunturn/internal/transport/packet"
)

func siteRawSocket(t *testing.T, name string) int {
	t.Helper()
	i, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: i.Index, Protocol: htons(unix.ETH_P_ALL)}); err != nil {
		t.Fatal(err)
	}
	return fd
}
func htons(v uint16) uint16 { return v<<8 | v>>8 }
func siteInject(t *testing.T, fd int, source, destination string, b []byte) {
	t.Helper()
	src, err := net.InterfaceByName(source)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := net.InterfaceByName(destination)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 14+len(b))
	copy(frame, dst.HardwareAddr)
	copy(frame[6:], src.HardwareAddr)
	typ := uint16(unix.ETH_P_IP)
	if b[0]>>4 == 6 {
		typ = unix.ETH_P_IPV6
	}
	binary.BigEndian.PutUint16(frame[12:14], typ)
	copy(frame[14:], b)
	if err = unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: src.Index, Protocol: htons(typ), Halen: 6}); err != nil {
		t.Fatal(err)
	}
}
func siteReceived(fd int, source, destination string, timeout time.Duration) bool {
	until := time.Now().Add(timeout)
	for time.Now().Before(until) {
		if n, _ := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 50); n == 0 {
			continue
		}
		b := make([]byte, 4096)
		n, _, err := unix.Recvfrom(fd, b, 0)
		if err != nil || n < 14 {
			continue
		}
		f, ok := packet.ParseNative(b[14:n])
		if ok && f.Source.String() == source && f.Destination.String() == destination && f.Network == "icmp" {
			return true
		}
	}
	return false
}
func siteForwardingTraffic(t *testing.T, l *Linux, m *Transactions, r Request, status Status) {
	t.Helper()
	ctx := context.Background()
	host, err := net.InterfaceByName("host0")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"neigh", "add", "198.18.50.2", "lladdr", host.HardwareAddr.String(), "dev", "lan0", "nud", "permanent"},
		{"-6", "neigh", "add", "fd42:50::2", "lladdr", host.HardwareAddr.String(), "dev", "lan0", "nud", "permanent"},
		{"link", "add", "wan0", "type", "veth", "peer", "name", "outside0"},
		{"link", "set", "wan0", "up"}, {"link", "set", "outside0", "up"},
		{"address", "add", "198.51.100.1/24", "dev", "wan0"},
	} {
		if _, err := l.run(ctx, args...); err != nil {
			t.Fatal(err)
		}
	}
	outside, _ := net.InterfaceByName("outside0")
	if _, err := l.run(ctx, "neigh", "add", "198.51.100.2", "lladdr", outside.HardwareAddr.String(), "dev", "wan0", "nud", "permanent"); err != nil {
		t.Fatal(err)
	}
	lanFD, wanFD := siteRawSocket(t, "host0"), siteRawSocket(t, "outside0")
	dev, err := tun.Open("ol-check")
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	packets := make(chan []byte, 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			b, e := dev.ReadPacket()
			if e != nil {
				return
			}
			select {
			case packets <- b:
			case <-stop:
				return
			}
		}
	}()
	for _, pair := range [][2]string{{"198.18.50.2", "198.19.0.1"}, {"fd42:50::2", "fd42:41::1"}} {
		siteInject(t, lanFD, "host0", "lan0", nativeEcho(pair[0], pair[1]))
		deadline := time.After(2 * time.Second)
		found := false
		for !found {
			select {
			case b := <-packets:
				f, ok := packet.ParseNative(b)
				found = ok && f.Source.String() == pair[0] && f.Destination.String() == pair[1]
			case <-deadline:
				t.Fatal("authorized LAN packet did not reach overlay", pair)
			}
		}
		reply := nativeEcho(pair[1], pair[0])
		h := 20
		typ := byte(0)
		if reply[0]>>4 == 6 {
			h = 40
			typ = 129
		}
		reply[h] = typ
		reply[h+2] = 0
		reply[h+3] = 0
		sum := nativeChecksum(reply[h:])
		if h == 40 {
			sum = packet.TransportChecksum(reply, h)
		}
		binary.BigEndian.PutUint16(reply[h+2:h+4], sum)
		if err = dev.WritePacket(reply); err != nil {
			t.Fatal(err)
		}
		if !siteReceived(lanFD, pair[1], pair[0], 2*time.Second) {
			t.Fatal("reply did not return to physical LAN", pair)
		}
	}
	// Enabling the LAN attachment must not turn this host into a general router.
	siteInject(t, lanFD, "host0", "lan0", nativeEcho("198.18.50.2", "198.51.100.2"))
	if siteReceived(wanFD, "198.18.50.2", "198.51.100.2", 250*time.Millisecond) {
		t.Fatal("unrelated physical forwarding enabled")
	}
	// An unrelated DNAT rule must not turn an allowed destination into access
	// to a different LAN/WAN. These rules exist only in this isolated namespace.
	if _, err := l.nftRun(ctx, []byte("add table ip user_dnat\nadd chain ip user_dnat pre { type nat hook prerouting priority -100; }\nadd rule ip user_dnat pre iifname \"ol-check\" ip daddr 198.18.50.200 dnat to 198.51.100.2\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if err := dev.WritePacket(nativeEcho("198.19.0.2", "198.18.50.200")); err != nil {
		t.Fatal(err)
	}
	if siteReceived(wanFD, "198.19.0.2", "198.51.100.2", 300*time.Millisecond) {
		t.Fatal("post-DNAT destination escaped authorization")
	}
	if _, err := l.nftRun(ctx, []byte("delete table ip user_dnat\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	// Source spoofing still meets the guard on the actual packet path.
	siteInject(t, lanFD, "host0", "lan0", nativeEcho("198.18.50.250", "198.19.0.1"))
	// This address is within the granted /24 and must remain valid: a session is
	// not bound to a single host IP. A distinct subnet is outside the grant.
	deadline := time.After(time.Second)
	found := false
	for !found {
		select {
		case b := <-packets:
			f, ok := packet.ParseNative(b)
			found = ok && f.Source.String() == "198.18.50.250"
		case <-deadline:
			t.Fatal("authorized multiple source IPs rejected")
		}
	}
	siteInject(t, lanFD, "host0", "lan0", nativeEcho("198.18.51.2", "198.19.0.1"))
	select {
	case b := <-packets:
		if f, ok := packet.ParseNative(b); ok && f.Source.String() == "198.18.51.2" {
			t.Fatal("forged source admitted")
		}
	case <-time.After(150 * time.Millisecond):
	}
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, status.Transaction}}); err != nil {
		t.Fatal(err)
	}
	siteInject(t, lanFD, "host0", "lan0", nativeEcho("198.18.50.2", "198.19.0.1"))
	select {
	case b := <-packets:
		if f, ok := packet.ParseNative(b); ok && f.Source.String() == "198.18.50.2" {
			t.Fatal("revoked attachment traffic admitted")
		}
	case <-time.After(150 * time.Millisecond):
	}
}

func siteLocalOnlyTraffic(t *testing.T, l *Linux, m *Transactions) {
	t.Helper()
	ctx := context.Background()
	global := ForwardingSpec{Interface: "all", Family: "ipv6"}
	lan := ForwardingSpec{Interface: "lan0", Family: "ipv4"}
	beforeGlobal, err := forwardingRead(global, "forwarding")
	if err != nil {
		t.Fatal(err)
	}
	beforeLAN, err := forwardingRead(lan, "forwarding")
	if err != nil {
		t.Fatal(err)
	}
	// This test runs only in its disposable network namespace. Simulate an
	// operator's existing router settings; the production driver never writes all.
	if err = forwardingWrite(global, "forwarding", 1); err != nil {
		t.Fatal(err)
	}
	if err = forwardingWrite(lan, "forwarding", 1); err != nil {
		t.Fatal(err)
	}
	defer forwardingWrite(global, "forwarding", beforeGlobal)
	defer forwardingWrite(lan, "forwarding", beforeLAN)
	r := siteRequest(t)
	var resources []Resource
	for _, res := range r.Resources {
		if res.Kind == Forwarding {
			continue
		}
		if res.Kind == TUN {
			i, _ := spec[InterfaceSpec](res)
			i.Forward = false
			res = resourceSpec(t, TUN, res.ID, i)
		}
		resources = append(resources, res)
	}
	r.Resources = resources
	s := txnApply(t, m, txnPlan(t, m, r))
	dev, err := tun.Open("ol-check")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		dev.Close()
		if _, err := m.Recover(ctx, r.Owner, s.Transaction); err != nil {
			t.Error(err)
		}
	}()
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err != nil {
		t.Fatal(err)
	}
	packets := make(chan []byte, 16)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			b, err := dev.ReadPacket()
			if err != nil {
				return
			}
			select {
			case packets <- b:
			case <-stop:
				return
			}
		}
	}()
	fd := siteRawSocket(t, "host0")
	for _, pair := range [][2]string{{"198.18.50.2", "198.19.0.1"}, {"fd42:50::2", "fd42:41::1"}} {
		siteInject(t, fd, "host0", "lan0", nativeEcho(pair[0], pair[1]))
	}
	deadline := time.After(300 * time.Millisecond)
	for {
		select {
		case b := <-packets:
			if f, ok := packet.ParseNative(b); ok && f.Network == "icmp" {
				t.Fatal("global forwarding bypassed local-only TUN", f)
			}
		case <-deadline:
			return
		}
	}
}
