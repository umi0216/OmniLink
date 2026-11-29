package stream

import (
	"context"
	"net"
	"sync"
	"time"
)

// Guard checks current policy at actual I/O boundaries and closes idle revoked
// sockets. The check must be local, bounded and safe for concurrent use.
func Guard(ctx context.Context, c net.Conn, check func() error, release func()) net.Conn {
	g := &guardedConn{Conn: c, check: check, release: release, done: make(chan struct{})}
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				g.Close()
				return
			case <-g.done:
				return
			case <-ticker.C:
				if check() != nil {
					g.Close()
					return
				}
			}
		}
	}()
	return g
}

type guardedConn struct {
	net.Conn
	check   func() error
	release func()
	once    sync.Once
	done    chan struct{}
}

func (c *guardedConn) Read(b []byte) (int, error) {
	if err := c.check(); err != nil {
		c.Close()
		return 0, err
	}
	n, err := c.Conn.Read(b)
	if denied := c.check(); denied != nil {
		c.Close()
		return 0, denied
	}
	return n, err
}
func (c *guardedConn) Write(b []byte) (int, error) {
	if err := c.check(); err != nil {
		c.Close()
		return 0, err
	}
	return c.Conn.Write(b)
}
func (c *guardedConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.done)
		err = c.Conn.Close()
		if c.release != nil {
			c.release()
		}
	})
	return err
}
func (c *guardedConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}
