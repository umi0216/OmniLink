package packet

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// Endpoint preserves IP packet boundaries. Reads return owned buffers; writes
// consume the input before returning. One concurrent reader and writer are
// supported; Close must unblock both. Native executors need not use this stream.
type Endpoint interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
	Close() error
}

type framedEndpoint struct {
	conn net.Conn
	mu   sync.Mutex
}

// NewStream explicitly adapts a reliable byte stream to packet framing.
func NewStream(c net.Conn) Endpoint                   { return &framedEndpoint{conn: c} }
func (e *framedEndpoint) ReadPacket() ([]byte, error) { return Read(e.conn) }
func (e *framedEndpoint) WritePacket(p []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	return Write(e.conn, p)
}
func (e *framedEndpoint) Close() error { return e.conn.Close() }

// BridgeEgress enforces each direction at the actual data boundary. A missing
// guard is an error, never permission to pass arbitrary packets through.
func BridgeEgress(ctx context.Context, local, remote Endpoint, guard *EgressGuard) error {
	if guard == nil {
		return errors.New("packet policy required")
	}
	stop := context.AfterFunc(ctx, func() { local.Close(); remote.Close() })
	defer stop()
	done := make(chan error, 2)
	copyPackets := func(dst, src Endpoint, outbound bool) {
		defer func() { local.Close(); remote.Close() }()
		for {
			p, err := src.ReadPacket()
			if err != nil {
				done <- err
				return
			}
			if !guard.Allow(p, outbound) {
				continue
			}
			if err = dst.WritePacket(p); err != nil {
				done <- err
				return
			}
		}
	}
	go copyPackets(remote, local, true)
	go copyPackets(local, remote, false)
	err := <-done
	<-done
	return err
}
