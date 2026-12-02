package datagram

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Listener turns a local UDP socket into bounded, source-bound associations.
// Accept returns connected message endpoints, not byte streams. An idle sender
// is retired after two minutes; accepted endpoints must also enforce live grants.
type Listener struct {
	socket           *net.UDPConn
	mu               sync.Mutex
	writeMu          sync.Mutex
	peers            map[netip.AddrPort]*association
	pending          chan net.Conn
	done, readerDone chan struct{}
	once             sync.Once
}

func Listen(address string) (*Listener, error) {
	a, e := net.ResolveUDPAddr("udp", address)
	if e != nil {
		return nil, e
	}
	if !a.IP.IsLoopback() {
		return nil, errors.New("datagram acquisition must bind loopback")
	}
	s, e := net.ListenUDP("udp", a)
	if e != nil {
		return nil, e
	}
	l := &Listener{socket: s, peers: map[netip.AddrPort]*association{}, pending: make(chan net.Conn, 32), done: make(chan struct{}), readerDone: make(chan struct{})}
	go l.read()
	return l, nil
}
func (l *Listener) Addr() net.Addr { return l.socket.LocalAddr() }
func (l *Listener) Accept() (net.Conn, error) {
	for {
		select {
		case <-l.done:
			return nil, net.ErrClosed
		case c := <-l.pending:
			a := c.(*association)
			select {
			case <-a.done:
				continue
			case <-l.done:
				a.Close()
				return nil, net.ErrClosed
			default:
				return c, nil
			}
		}
	}
}
func (l *Listener) stop() {
	l.once.Do(func() {
		close(l.done)
		l.socket.Close()
		l.mu.Lock()
		peers := make([]*association, 0, len(l.peers))
		for _, a := range l.peers {
			peers = append(peers, a)
		}
		l.mu.Unlock()
		for _, a := range peers {
			a.Close()
		}
	})
}
func (l *Listener) Close() error { l.stop(); <-l.readerDone; return nil }

func (l *Listener) read() {
	defer close(l.readerDone)
	defer l.stop()
	buf := make([]byte, MaxPayload+1)
	for {
		l.socket.SetReadDeadline(time.Now().Add(time.Second))
		n, from, e := l.socket.ReadFromUDPAddrPort(buf)
		now := time.Now()
		l.mu.Lock()
		var expired []*association
		for _, a := range l.peers {
			if now.UnixNano()-a.last.Load() > int64(2*time.Minute) {
				expired = append(expired, a)
			}
		}
		l.mu.Unlock()
		for _, a := range expired {
			a.Close()
		}
		if e != nil {
			select {
			case <-l.done:
				return
			default:
			}
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if n > MaxPayload {
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		l.mu.Lock()
		a := l.peers[from]
		if a == nil && len(l.peers) < 32 {
			a = &association{parent: l, remote: from, done: make(chan struct{}), wake: make(chan struct{}, 1), queue: make(chan []byte, 8)}
			a.last.Store(now.UnixNano())
			l.peers[from] = a
			select {
			case l.pending <- a:
			default:
				delete(l.peers, from)
				a = nil
			}
		}
		l.mu.Unlock()
		if a == nil {
			continue
		}
		a.mu.Lock()
		if a.closed || a.queued+n > 256<<10 {
			a.mu.Unlock()
			continue
		}
		packet := append([]byte{}, buf[:n]...)
		select {
		case a.queue <- packet:
			a.queued += n
			a.last.Store(now.UnixNano())
		default:
		}
		a.mu.Unlock()
	}
}

type association struct {
	parent                      *Listener
	remote                      netip.AddrPort
	queue                       chan []byte
	done, wake                  chan struct{}
	mu, readMu                  sync.Mutex
	closed                      bool
	queued                      int
	readDeadline, writeDeadline time.Time
	last                        atomic.Int64
}

func (a *association) LocalAddr() net.Addr  { return a.parent.Addr() }
func (a *association) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(a.remote) }
func (a *association) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	close(a.done)
	for len(a.queue) > 0 {
		<-a.queue
	}
	a.queued = 0
	a.mu.Unlock()
	a.parent.mu.Lock()
	if a.parent.peers[a.remote] == a {
		delete(a.parent.peers, a.remote)
	}
	a.parent.mu.Unlock()
	return nil
}
func (a *association) Read(b []byte) (int, error) {
	a.readMu.Lock()
	defer a.readMu.Unlock()
	for {
		a.mu.Lock()
		deadline, closed := a.readDeadline, a.closed
		a.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			if !time.Now().Before(deadline) {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		var packet []byte
		var err error
		retry := false
		select {
		case <-a.done:
			err = net.ErrClosed
		case <-timeout:
			err = os.ErrDeadlineExceeded
		case <-a.wake:
			retry = true
		case packet = <-a.queue:
		}
		if timer != nil {
			timer.Stop()
		}
		if retry {
			continue
		}
		if err != nil {
			return 0, err
		}
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			return 0, net.ErrClosed
		}
		a.queued -= len(packet)
		a.mu.Unlock()
		if len(packet) > len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, packet), nil
	}
}
func (a *association) Write(b []byte) (int, error) {
	if len(b) > MaxPayload {
		return 0, errors.New("datagram exceeds payload limit")
	}
	l := a.parent
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	a.mu.Lock()
	deadline, closed := a.writeDeadline, a.closed
	a.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	bound := time.Now().Add(10 * time.Second)
	if deadline.IsZero() || deadline.After(bound) {
		deadline = bound
	}
	l.socket.SetWriteDeadline(deadline)
	n, e := l.socket.WriteToUDPAddrPort(b, a.remote)
	if e == nil {
		a.last.Store(time.Now().UnixNano())
	}
	return n, e
}
func (a *association) SetDeadline(t time.Time) error {
	a.SetWriteDeadline(t)
	return a.SetReadDeadline(t)
}
func (a *association) SetReadDeadline(t time.Time) error {
	a.mu.Lock()
	a.readDeadline = t
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return nil
}
func (a *association) SetWriteDeadline(t time.Time) error {
	a.mu.Lock()
	a.writeDeadline = t
	a.mu.Unlock()
	return nil
}
