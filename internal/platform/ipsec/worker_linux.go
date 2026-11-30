//go:build linux

package ipsec

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/model"
)

func command(ctx context.Context, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), "STRONGSWAN_CONF=/etc/strongswan.conf")
	c.WaitDelay = time.Second
	out, e := c.Output()
	if e != nil {
		return nil, fmt.Errorf("IPsec operation %s failed: %w", filepath.Base(name), e)
	}
	return out, nil
}
func workerNamespaces() bool {
	for i, kind := range []string{"net", "mnt"} {
		// These descriptors were opened by the manager before clone. Comparing our
		// own handles avoids CAP_SYS_PTRACE and access to a host process namespace.
		inherited := os.NewFile(uintptr(5+i), "parent-"+kind)
		if inherited == nil {
			return false
		}
		parent, e := inherited.Stat()
		inherited.Close()
		current, f := os.Stat("/proc/self/ns/" + kind)
		if e != nil || f != nil || os.SameFile(parent, current) {
			return false
		}
	}
	return true
}
func ownedPacket(p []byte, src, dst model.SourceSet) bool {
	if len(p) < 20 || len(p) > MTU {
		return false
	}
	var a, b netip.Addr
	switch p[0] >> 4 {
	case 4:
		if p[0] != 0x45 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
			return false
		}
		a = netip.AddrFrom4([4]byte(p[12:16]))
		b = netip.AddrFrom4([4]byte(p[16:20]))
	case 6:
		if len(p) < 40 || int(binary.BigEndian.Uint16(p[4:6]))+40 != len(p) {
			return false
		}
		a = netip.AddrFrom16([16]byte(p[8:24]))
		b = netip.AddrFrom16([16]byte(p[24:40]))
	default:
		return false
	}
	return src.Allows(a) && dst.Allows(b)
}
func inheritedConn(fd uintptr) (net.Conn, error) {
	f := os.NewFile(fd, "ipsec-private-channel")
	if f == nil {
		return nil, errors.New("IPsec worker channel missing")
	}
	defer f.Close()
	return net.FileConn(f)
}

// RunWorker is an internal child entry point. It requires fresh network and
// mount namespaces; descriptors 3 and 4 are private datagram/packet channels.
// Authority and a renewable finite lease remain owned by Network Manager.
func RunWorker(parent context.Context) error {
	if os.Geteuid() != 0 || !workerNamespaces() {
		return errors.New("IPsec worker requires isolated root namespaces")
	}
	if e := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); e != nil {
		return e
	}
	unix.Umask(0077)
	var s Spec
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 16385))
	decoder.DisallowUnknownFields()
	if e := decoder.Decode(&s); e != nil {
		return errors.New("invalid IPsec worker request")
	}
	if e := s.Validate(); e != nil {
		return e
	}
	if e := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); e != nil {
		return e
	}
	if e := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); e != nil {
		return e
	}
	if e := unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0700,size=8m"); e != nil {
		return e
	}
	if e := os.MkdirAll("/run/omnilink-swanctl", 0700); e != nil {
		return e
	}
	config, e := connectionConfig(s)
	if e != nil {
		return e
	}
	for _, f := range []struct{ path, body, target string }{{"/run/omnilink-strongswan.conf", daemonConfig(), "/etc/strongswan.conf"}, {"/run/omnilink-swanctl/swanctl.conf", config, ""}} {
		if e := os.WriteFile(f.path, []byte(f.body), 0600); e != nil {
			return e
		}
		if f.target != "" {
			if e := unix.Mount(f.path, f.target, "", unix.MS_BIND, ""); e != nil {
				return e
			}
		}
	}
	if e := unix.Mount("/run/omnilink-swanctl", "/etc/swanctl", "", unix.MS_BIND, ""); e != nil {
		return e
	}
	// No runtime secret or namespace resource is written into the host ledger.
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	setup, setupDone := context.WithTimeout(ctx, 30*time.Second)
	defer setupDone()
	ip, e := exec.LookPath("ip")
	if e != nil {
		return e
	}
	if _, e = command(setup, ip, "link", "set", "lo", "up"); e != nil {
		return e
	}
	for _, v := range []struct{ path, value string }{{"ipv4/ip_forward", "1"}, {"ipv4/conf/all/route_localnet", "1"}, {"ipv4/conf/all/rp_filter", "0"}, {"ipv4/conf/default/rp_filter", "0"}, {"ipv6/conf/all/forwarding", "1"}} {
		if e = os.WriteFile("/proc/sys/net/"+v.path, []byte(v.value), 0600); e != nil {
			return e
		}
	}
	fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	ifr, e := unix.NewIfreq("ol-inner")
	if e != nil {
		unix.Close(fd)
		return e
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if e = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); e != nil {
		unix.Close(fd)
		return e
	}
	// TUN becomes pollable only after TUNSETIFF. Constructing os.File earlier
	// permanently marks its poll descriptor unusable and breaks cancellation.
	device := os.NewFile(uintptr(fd), "ol-inner")
	defer device.Close()
	for _, args := range [][]string{{"link", "set", "ol-inner", "mtu", "1280", "up"}, {"link", "add", "ol-ipsec", "type", "xfrm", "if_id", "42"}, {"link", "set", "ol-ipsec", "mtu", "1280", "up"}} {
		if _, e = command(setup, ip, args...); e != nil {
			return e
		}
	}
	for i, prefixes := range [][]string{s.LocalPrefixes, s.RemotePrefixes} {
		name := "ol-inner"
		if i == 1 {
			name = "ol-ipsec"
		}
		for _, p := range prefixes {
			family := "-4"
			if strings.Contains(p, ":") {
				family = "-6"
			}
			if _, e = command(setup, ip, family, "route", "add", p, "dev", name); e != nil {
				return e
			}
		}
	}
	wire, e := inheritedConn(3)
	if e != nil {
		return e
	}
	defer wire.Close()
	packets, e := inheritedConn(4)
	if e != nil {
		return e
	}
	defer packets.Close()
	udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 14500})
	if e != nil {
		return e
	}
	defer udp.Close()
	local, _ := model.ParseSourceSet(s.LocalPrefixes)
	remote, _ := model.ParseSourceSet(s.RemotePrefixes)
	var once sync.Once
	closeIO := func() { once.Do(func() { wire.Close(); packets.Close(); udp.Close(); device.Close() }) }
	abort := context.AfterFunc(ctx, closeIO)
	defer abort()
	var workers sync.WaitGroup
	pump := func(name string, fn func() error) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := fn(); ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "IPsec worker channel %s closed: %v\n", name, err)
			}
			cancel()
			closeIO()
		}()
	}
	defer func() { cancel(); closeIO(); workers.Wait() }()
	pump("carrier-in", func() error {
		b := make([]byte, MaxDatagram+1)
		for {
			n, e := wire.Read(b)
			if e != nil {
				return e
			}
			if n == 0 || n > MaxDatagram {
				return errors.New("invalid IPsec datagram")
			}
			if _, e = udp.WriteToUDP(b[:n], &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4500}); e != nil {
				return e
			}
		}
	})
	pump("carrier-out", func() error {
		b := make([]byte, MaxDatagram+1)
		for {
			n, a, e := udp.ReadFromUDP(b)
			if e != nil {
				return e
			}
			if n == 0 || n > MaxDatagram || a.Port != 4500 || !a.IP.Equal(net.IPv4(127, 0, 0, 1)) {
				continue
			}
			if _, e = wire.Write(b[:n]); e != nil {
				return e
			}
		}
	})
	pump("packet-in", func() error {
		b := make([]byte, MTU+1)
		for {
			n, e := packets.Read(b)
			if e != nil {
				return e
			}
			if !ownedPacket(b[:n], local, remote) {
				continue
			}
			if _, e = device.Write(b[:n]); e != nil {
				return e
			}
		}
	})
	pump("packet-out", func() error {
		b := make([]byte, MTU+1)
		for {
			n, e := device.Read(b)
			if e != nil {
				return e
			}
			if !ownedPacket(b[:n], remote, local) {
				continue
			}
			if _, e = packets.Write(b[:n]); e != nil {
				return e
			}
		}
	})
	daemon := exec.CommandContext(ctx, "/usr/lib/ipsec/charon")
	daemon.Env = append(os.Environ(), "STRONGSWAN_CONF=/etc/strongswan.conf")
	daemon.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	daemon.WaitDelay = time.Second
	// The child uses only fixed log level 1. Keep its output off the IPC channel.
	daemon.Stdout = os.Stderr
	daemon.Stderr = os.Stderr
	if e = daemon.Start(); e != nil {
		return e
	}
	daemonDone := make(chan error, 1)
	go func() { daemonDone <- daemon.Wait(); cancel() }()
	defer func() { cancel(); <-daemonDone }()
	for {
		if _, e = os.Stat("/run/charon.vici"); e == nil {
			break
		}
		select {
		case <-setup.Done():
			return errors.New("IPsec daemon startup expired")
		case <-time.After(25 * time.Millisecond):
		}
	}
	swanctl, e := exec.LookPath("swanctl")
	if e != nil {
		return e
	}
	if _, e = command(setup, swanctl, "--load-all", "--file", "/etc/swanctl/swanctl.conf"); e != nil {
		return e
	}
	if s.Initiator {
		if _, e = command(setup, swanctl, "--initiate", "--child", "packets", "--timeout", "20"); e != nil {
			return e
		}
	}
	for {
		out, e := command(setup, swanctl, "--list-sas", "--raw")
		if e != nil {
			return e
		}
		if bytes.Contains(out, []byte("INSTALLED")) {
			break
		}
		select {
		case <-setup.Done():
			return errors.New("IPsec security association unavailable")
		case <-time.After(100 * time.Millisecond):
		}
	}
	setupDone()
	if _, e = io.WriteString(os.Stdout, "{\"ready\":true}\n"); e != nil {
		return e
	}
	<-ctx.Done()
	return ctx.Err()
}
