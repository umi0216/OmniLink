//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func kernelFeedback(p []byte) []byte {
	h := 20
	if p[0]>>4 == 6 {
		h = 40
	}
	b := make([]byte, h+8+h+8)
	copy(b, p[:h])
	if h == 20 {
		b[9] = 1
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		copy(b[12:16], p[16:20])
		copy(b[16:20], p[12:16])
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:12], nativeChecksum(b[:20]))
		b[h], b[h+1] = 3, 3
	} else {
		b[6] = 58
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		copy(b[8:24], p[24:40])
		copy(b[24:40], p[8:24])
		b[h], b[h+1] = 1, 4
	}
	copy(b[h+8:], p[:h+8])
	sum := nativeChecksum(b[h:])
	if h == 40 {
		sum = packet.TransportChecksum(b, h)
	}
	binary.BigEndian.PutUint16(b[h+2:h+4], sum)
	return b
}

func TestEndpointFeedbackKernelNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_FEEDBACK_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
			t.Skip("user namespaces unavailable")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			t.Skip("nft unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestEndpointFeedbackKernelNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_FEEDBACK_NAMESPACE=1")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 0, ip: ip}
	if err := l.EnableKernelGuard(); err != nil {
		t.Fatal(err)
	}
	m, err := Open(filepath.Join(t.TempDir(), "journal"), l, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r := guardedRequest(t)
	g, _ := DecodeGuard(r.Resources[1])
	g.ErrorFeedback = true
	g.PostDNAT = true
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	s, applyErr := m.Apply(ctx, txnPlan(t, m, r))
	if applyErr != nil {
		dump, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", guardTable(g))
		expected, _ := json.Marshal(guardObjects(g, s.Transaction))
		t.Fatalf("%v actual=%s expected=%s", applyErr, dump, expected)
	}
	ref := TransactionRef{r.Owner, s.Transaction}
	if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	renew := func(live bool) {
		until := time.Time{}
		if live {
			until = time.Now().Add(MaxGuardLease)
		}
		if err := m.Renew(ctx, GuardLease{TransactionRef: ref, Until: until}); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	req, _ := unix.NewIfreq("ol-check")
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		if _, err := l.run(ctx, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("link", "set", "lo", "up")
	run("route", "add", "198.19.0.0/24", "dev", "ol-check")
	run("-6", "route", "add", "fd42:41::/64", "dev", "ol-check")
	for _, pair := range [][2]string{{"198.18.99.2", "198.19.0.1"}, {"fd42:40::2", "fd42:41::1"}} {
		for _, live := range []bool{true, false} {
			renew(true)
			c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(pair[0])}, &net.UDPAddr{IP: net.ParseIP(pair[1]), Port: 8080})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.Write([]byte("correlated")); err != nil {
				t.Fatal(err)
			}
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(fds, 1000)
			if err != nil || n == 0 {
				t.Fatal("request blocked", err)
			}
			p := make([]byte, 1500)
			n, err = unix.Read(fd, p)
			if err != nil {
				t.Fatal(err)
			}
			renew(live)
			if _, err = unix.Write(fd, kernelFeedback(p[:n])); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, err = c.Read(make([]byte, 64))
			c.Close()
			if live && !errors.Is(err, unix.ECONNREFUSED) {
				t.Fatal("valid feedback blocked", pair, err)
			}
			var ne net.Error
			if !live && (!errors.As(err, &ne) || !ne.Timeout()) {
				t.Fatal("expired guard admitted feedback", err)
			}
		}
	}
	run("route", "del", "198.19.0.0/24", "dev", "ol-check")
	run("-6", "route", "del", "fd42:41::/64", "dev", "ol-check")
	unix.Close(fd)
	fd = -1
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
}
