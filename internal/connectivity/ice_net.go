package connectivity

import (
	"errors"
	"net"
	"time"

	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
	"stunturn/internal/transport/socketx"
)

// TURN TCP and TLS carry full encrypted packets, not only STUN's small checks.
// Apply the same pre-connect segment policy as coordinator connections so a
// successful small handshake does not conceal a broken large-segment path.
// UDP sockets, host interfaces and the OS routing/MTU configuration are intact.
type iceNet struct{ transport.Net }

func newICENet() (*iceNet, error) {
	n, err := stdnet.NewNet()
	if err != nil {
		return nil, err
	}
	return &iceNet{Net: n}, nil
}

func (n *iceNet) DialTCP(network string, local, remote *net.TCPAddr) (transport.TCPConn, error) {
	if remote == nil || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return nil, errors.New("invalid TURN TCP endpoint")
	}
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	if local != nil {
		d.LocalAddr = local
	}
	socketx.BoundTCPSegments(d)
	c, err := d.Dial(network, remote.String())
	if err != nil {
		return nil, err
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		c.Close()
		return nil, errors.New("TURN requires a TCP socket")
	}
	return &iceTCPConn{TCPConn: tcp, writer: &iceWriteConn{Conn: tcp, timeout: 5 * time.Second}}, nil
}
