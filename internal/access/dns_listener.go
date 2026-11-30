package access

import (
	"context"
	"errors"
	"net"
	"sync"
)

// DNS always binds both loopback families explicitly. Readiness is all-or-none;
// an IPv6 bind failure must never masquerade as dual-stack DNS protection.
func dnsListenAddresses(address string) [2]string {
	_, port, _ := net.SplitHostPort(address)
	return [2]string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)}
}

type dnsStreamResult struct {
	conn net.Conn
	err  error
}
type dnsStreams struct {
	listeners [2]net.Listener
	ready     chan dnsStreamResult
	stop      chan struct{}
	once      sync.Once
	workers   sync.WaitGroup
}

func listenDNSStreams(address string) (net.Listener, error) {
	d := &dnsStreams{ready: make(chan dnsStreamResult), stop: make(chan struct{})}
	for i, addr := range dnsListenAddresses(address) {
		l, err := net.Listen([]string{"tcp4", "tcp6"}[i], addr)
		if err != nil {
			for _, opened := range d.listeners {
				if opened != nil {
					opened.Close()
				}
			}
			return nil, err
		}
		d.listeners[i] = l
	}
	for _, l := range d.listeners {
		d.workers.Add(1)
		go func() {
			defer d.workers.Done()
			for {
				c, err := l.Accept()
				select {
				case d.ready <- dnsStreamResult{c, err}:
				case <-d.stop:
					if c != nil {
						c.Close()
					}
					return
				}
				if err != nil {
					return
				}
			}
		}()
	}
	return d, nil
}
func (d *dnsStreams) Accept() (net.Conn, error) {
	select {
	case <-d.stop:
		return nil, net.ErrClosed
	case result := <-d.ready:
		return result.conn, result.err
	}
}
func (d *dnsStreams) Addr() net.Addr { return d.listeners[0].Addr() }
func (d *dnsStreams) Close() error {
	d.once.Do(func() {
		close(d.stop)
		for _, l := range d.listeners {
			l.Close()
		}
	})
	d.workers.Wait()
	return nil
}

type DNSPackets struct{ listeners [2]net.PacketConn }

func listenDNSPackets(address string) (*DNSPackets, error) {
	d := &DNSPackets{}
	for i, addr := range dnsListenAddresses(address) {
		c, err := net.ListenPacket([]string{"udp4", "udp6"}[i], addr)
		if err != nil {
			d.Close()
			return nil, err
		}
		d.listeners[i] = c
	}
	return d, nil
}
func (d *DNSPackets) Close() error {
	var err error
	for _, c := range d.listeners {
		if c != nil {
			err = errors.Join(err, c.Close())
		}
	}
	return err
}
func (d *DNSPackets) serve(parent context.Context, client *DNSClient) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	results := make(chan error, 2)
	for _, c := range d.listeners {
		go func() { results <- client.ServeUDP(ctx, c) }()
	}
	err := <-results
	cancel()
	return errors.Join(err, <-results)
}
