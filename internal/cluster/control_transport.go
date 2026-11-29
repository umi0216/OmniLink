package cluster

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/raft"
)

// Ordinary Raft RPC frames are unchanged. Only internal control streams use
// this discriminator, carried over the independently authenticated WSS link.
const controlStreamByte byte = 0x7f

type prefixedConn struct {
	net.Conn
	first []byte
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(p, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (s *clusterStreams) dispatch(conn net.Conn) {
	select {
	case s.handshakes <- struct{}{}:
	default:
		conn.Close()
		return
	}
	go func() {
		defer func() { <-s.handshakes }()
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		var first [1]byte
		if _, err := io.ReadFull(conn, first[:]); err != nil {
			conn.Close()
			return
		}
		conn.SetReadDeadline(time.Time{})
		queue := s.incoming
		if first[0] == controlStreamByte {
			queue = s.controlIncoming
		} else {
			conn = &prefixedConn{Conn: conn, first: first[:]}
		}
		select {
		case queue <- conn:
		case <-s.ctx.Done():
			conn.Close()
		}
	}()
}

type controlListener struct {
	streams *clusterStreams
	done    chan struct{}
	once    sync.Once
}

func (l *controlListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.streams.controlIncoming:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.streams.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (l *controlListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *controlListener) Addr() net.Addr { return l.streams.Addr() }

func (n *Node) ControlListener() net.Listener {
	return &controlListener{streams: n.transport, done: make(chan struct{})}
}
func (n *Node) DialControl(ctx context.Context, id string) (net.Conn, error) {
	timeout := 3 * time.Second
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < timeout {
		timeout = time.Until(deadline)
	}
	if timeout <= 0 {
		return nil, context.DeadlineExceeded
	}
	conn, err := n.transport.Dial(raft.ServerAddress(id), timeout)
	if err != nil {
		return nil, err
	}
	conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = conn.Write([]byte{controlStreamByte})
	conn.SetWriteDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
