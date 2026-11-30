package connectivity

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// A carrier belongs to exactly one authenticated peer path. Synthetic addresses
// satisfy QUIC's PacketConn interface; they never become OS routes or identity.
var carrierPeer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}

type carrierDeadline struct {
	mu      sync.Mutex
	at      time.Time
	changed chan struct{}
}

func (d *carrierDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = t
	if d.changed != nil {
		close(d.changed)
	}
	d.changed = make(chan struct{})
}
func (d *carrierDeadline) get(limit time.Time) (time.Time, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	t := d.at
	if !limit.IsZero() && (t.IsZero() || limit.Before(t)) {
		t = limit
	}
	return t, d.changed
}
func carrierTimer(t time.Time) (<-chan time.Time, func()) {
	if t.IsZero() {
		return nil, func() {}
	}
	timer := time.NewTimer(max(time.Duration(0), time.Until(t)))
	return timer.C, func() { timer.Stop() }
}

type carrierWrite struct {
	data   []byte
	result chan carrierWriteResult
}
type carrierWriteResult struct {
	n   int
	err error
}

type connectedPacketCarrier struct {
	carrier                     io.ReadWriteCloser
	done                        chan struct{}
	incoming                    chan []byte
	outgoing                    chan carrierWrite
	readDeadline, writeDeadline carrierDeadline
	once                        sync.Once
	workers                     sync.WaitGroup
	sent, received, dropped     atomic.Uint64
}

func newPacketCarrier(raw io.ReadWriteCloser) *connectedPacketCarrier {
	c := &connectedPacketCarrier{carrier: raw, done: make(chan struct{}), incoming: make(chan []byte, 64), outgoing: make(chan carrierWrite)}
	c.workers.Add(2)
	go func() {
		defer c.workers.Done()
		buffer := make([]byte, 2048)
		for {
			n, err := raw.Read(buffer)
			if err != nil || n <= 0 {
				c.abort()
				return
			}
			c.received.Add(uint64(n))
			p := bytes.Clone(buffer[:n])
			select {
			case <-c.done:
				return
			case c.incoming <- p:
			default:
				c.dropped.Add(1)
			}
		}
	}()
	go func() {
		defer c.workers.Done()
		for {
			select {
			case <-c.done:
				return
			case request := <-c.outgoing:
				n, err := raw.Write(request.data)
				if err == nil && n != len(request.data) {
					err = io.ErrShortWrite
				}
				c.sent.Add(uint64(n))
				request.result <- carrierWriteResult{n, err}
				if err != nil {
					c.abort()
					return
				}
			}
		}
	}()
	return c
}

// abort never joins workers: it is also used by the pumps themselves. Close is
// the sole joining operation, including deadline-triggered write cancellation.
func (c *connectedPacketCarrier) abort()       { c.once.Do(func() { close(c.done); _ = c.carrier.Close() }) }
func (c *connectedPacketCarrier) Close() error { c.abort(); c.workers.Wait(); return nil }
func (c *connectedPacketCarrier) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2}
}
func (c *connectedPacketCarrier) SetReadDeadline(t time.Time) error {
	c.readDeadline.set(t)
	return nil
}
func (c *connectedPacketCarrier) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.set(t)
	return nil
}
func (c *connectedPacketCarrier) SetDeadline(t time.Time) error {
	c.readDeadline.set(t)
	c.writeDeadline.set(t)
	return nil
}
func (c *connectedPacketCarrier) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-c.done:
			return 0, nil, net.ErrClosed
		default:
		}
		until, changed := c.readDeadline.get(time.Time{})
		if !until.IsZero() && !time.Now().Before(until) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		tick, stop := carrierTimer(until)
		select {
		case <-c.done:
			stop()
			return 0, nil, net.ErrClosed
		case <-changed:
			stop()
			continue
		case <-tick:
			stop()
			return 0, nil, os.ErrDeadlineExceeded
		case packet := <-c.incoming:
			stop()
			if len(packet) > len(p) {
				return 0, nil, io.ErrShortBuffer
			}
			return copy(p, packet), carrierPeer, nil
		}
	}
}
func (c *connectedPacketCarrier) WriteTo(p []byte, peer net.Addr) (int, error) {
	if peer == nil || peer.String() != carrierPeer.String() || len(p) > 2048 {
		return 0, errors.New("packet outside peer carrier")
	}
	request := carrierWrite{data: bytes.Clone(p), result: make(chan carrierWriteResult, 1)}
	limit := time.Now().Add(8 * time.Second)
	// nil the send channel once submitted, so changing a deadline cannot replay a
	// datagram. There is one bounded writer pump and no per-packet background task.
	send := c.outgoing
	for {
		select {
		case <-c.done:
			return 0, net.ErrClosed
		default:
		}
		until, changed := c.writeDeadline.get(limit)
		if !time.Now().Before(until) {
			if send == nil {
				c.abort()
			}
			return 0, os.ErrDeadlineExceeded
		}
		tick, stop := carrierTimer(until)
		select {
		case <-c.done:
			stop()
			return 0, net.ErrClosed
		case <-changed:
			stop()
			continue
		case <-tick:
			stop()
			c.abort()
			return 0, os.ErrDeadlineExceeded
		case send <- request:
			stop()
			send = nil
		case result := <-request.result:
			stop()
			return result.n, result.err
		}
	}
}
