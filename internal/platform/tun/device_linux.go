//go:build linux

package tun

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"regexp"
	"stunturn/internal/transport/packet"
	"sync"
)

type deviceEndpoint struct {
	f  *os.File
	mu sync.Mutex
}

func Open(name string) (packet.Endpoint, error) {
	if !regexp.MustCompile(`^ol-[a-z0-9-]{1,12}$`).MatchString(name) {
		return nil, errors.New("owned TUN name required")
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	req, err := unix.NewIfreq(name)
	if err == nil {
		req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &deviceEndpoint{f: os.NewFile(uintptr(fd), name)}, nil
}
func (d *deviceEndpoint) ReadPacket() ([]byte, error) {
	b := make([]byte, 65535)
	n, err := d.f.Read(b)
	return b[:n], err
}
func (d *deviceEndpoint) WritePacket(b []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.f.Write(b)
	return err
}
func (d *deviceEndpoint) Close() error { return d.f.Close() }
