//go:build linux

package tap

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"regexp"
	"stunturn/internal/transport/frame"
	"sync"
)

type endpoint struct {
	f  *os.File
	mu sync.Mutex
}

// Open attaches to a TAP already owned and configured by Network Manager. The
// unprivileged service cannot create a missing device or alter its network state.
func Open(name string) (frame.Endpoint, error) {
	if !regexp.MustCompile(`^ol-[a-z0-9-]{1,12}$`).MatchString(name) {
		return nil, errors.New("owned TAP name required")
	}
	fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	req, e := unix.NewIfreq(name)
	if e == nil {
		req.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
		e = unix.IoctlIfreq(fd, unix.TUNSETIFF, req)
	}
	if e != nil {
		unix.Close(fd)
		return nil, e
	}
	return &endpoint{f: os.NewFile(uintptr(fd), name)}, nil
}
func (e *endpoint) ReadFrame() ([]byte, error) {
	b := make([]byte, 65535)
	n, err := e.f.Read(b)
	return b[:n], err
}
func (e *endpoint) WriteFrame(b []byte) error {
	if _, ok := frame.Parse(b); !ok {
		return errors.New("unsupported Ethernet frame")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	n, err := e.f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return err
}
func (e *endpoint) Close() error { return e.f.Close() }
