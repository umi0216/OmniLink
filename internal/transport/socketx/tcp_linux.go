//go:build linux

package socketx

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// Applied before connect, this also advertises the receive MSS to the peer.
// TCP accounts for its options within this bound. 1200 leaves room below the
// IPv6 minimum MTU; it is an underlay transport policy, not a discovered path MTU.
func BoundTCPSegments(d *net.Dialer) {
	d.Control = func(network, address string, c syscall.RawConn) error {
		var optionErr error
		if err := c.Control(func(fd uintptr) {
			optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1200)
		}); err != nil {
			return err
		}
		return optionErr
	}
}
