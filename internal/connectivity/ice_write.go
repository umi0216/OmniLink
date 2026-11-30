package connectivity

import (
	"io"
	"net"
	"sync"
	"time"
)

// TURN's allocation Close sends a final refresh over the underlying TCP/TLS
// socket. The allocation deadline does not cover that socket write. Bound every
// underlay write, including cleanup, so ICE Close can join its workers even when
// the peer stops reading. A failed write retires the stream: partially written
// STUN/TURN frames cannot safely be retried on the same connection.
type iceWriteConn struct {
	net.Conn
	timeout               time.Duration
	writes                sync.Mutex
	mu                    sync.Mutex
	deadline, activeUntil time.Time
}

func (c *iceWriteConn) applyDeadline() error {
	d := c.deadline
	if !c.activeUntil.IsZero() && (d.IsZero() || c.activeUntil.Before(d)) {
		d = c.activeUntil
	}
	return c.Conn.SetWriteDeadline(d)
}

func (c *iceWriteConn) SetWriteDeadline(d time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = d
	return c.applyDeadline()
}

func (c *iceWriteConn) SetDeadline(d time.Time) error {
	if err := c.Conn.SetReadDeadline(d); err != nil {
		return err
	}
	return c.SetWriteDeadline(d)
}

func (c *iceWriteConn) Write(p []byte) (int, error) {
	c.writes.Lock()
	defer c.writes.Unlock()
	c.mu.Lock()
	c.activeUntil = time.Now().Add(c.timeout)
	err := c.applyDeadline()
	c.mu.Unlock()
	var n int
	if err == nil {
		n, err = c.Conn.Write(p)
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		// Unblock queued writers and the receive loop; do not leave cleanup
		// waiting for another write budget on a failed framed stream.
		_ = c.Conn.Close()
	}
	c.mu.Lock()
	c.activeUntil = time.Time{}
	if err == nil {
		err = c.applyDeadline()
	}
	c.mu.Unlock()
	return n, err
}

type iceTCPConn struct {
	*net.TCPConn
	writer *iceWriteConn
}

func (c *iceTCPConn) Write(p []byte) (int, error)        { return c.writer.Write(p) }
func (c *iceTCPConn) SetWriteDeadline(d time.Time) error { return c.writer.SetWriteDeadline(d) }
func (c *iceTCPConn) SetDeadline(d time.Time) error      { return c.writer.SetDeadline(d) }
func (c *iceTCPConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{c}, r)
}
