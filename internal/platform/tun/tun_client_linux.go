//go:build linux

package tun

import (
	"context"
	"errors"
	"net"
	"os"
	"regexp"
	"time"

	"golang.org/x/sys/unix"

	"stunturn/internal/transport/packet"
)

type Config struct {
	Interface string `json:"interface"`
	Endpoint  string `json:"endpoint"`
}

func Run(ctx context.Context, c Config) error {
	if !regexp.MustCompile(`^ol-[a-z0-9-]{1,12}$`).MatchString(c.Interface) {
		return errors.New("TUN requires a pre-created managed ol-* interface")
	}
	h, _, err := net.SplitHostPort(c.Endpoint)
	ip := net.ParseIP(h)
	if err != nil || ip == nil || (!ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
		return errors.New("TUN endpoint must be a local node packet listener")
	}
	if _, err := net.InterfaceByName(c.Interface); err != nil {
		return errors.New("create the persistent managed TUN for the service account first")
	}
	for ctx.Err() == nil {
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", c.Endpoint)
		if err == nil {
			fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if e != nil {
				conn.Close()
				return e
			}
			req, e := unix.NewIfreq(c.Interface)
			if e == nil {
				req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
				e = unix.IoctlIfreq(fd, unix.TUNSETIFF, req)
			}
			if e != nil {
				unix.Close(fd)
				conn.Close()
				return e
			}
			device := os.NewFile(uintptr(fd), "omnilink-tun")
			bridgePackets(ctx, device, conn)
			device.Close()
			conn.Close()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	return nil
}
func bridgePackets(ctx context.Context, device *os.File, c net.Conn) {
	stop := context.AfterFunc(ctx, func() { c.Close(); device.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.Close()
		b := make([]byte, 65535)
		for {
			n, err := device.Read(b)
			if err != nil {
				return
			}
			if err = packet.Write(c, b[:n]); err != nil {
				return
			}
		}
	}()
	for {
		b, err := packet.Read(c)
		if err != nil {
			break
		}
		if _, err = device.Write(b); err != nil {
			break
		}
	}
	device.Close()
	c.Close()
	<-done
}
