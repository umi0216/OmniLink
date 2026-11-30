package app

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"stunturn/internal/access"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/transport/stream"
)

type countedStream struct {
	net.Conn
	sent, received atomic.Uint64
}

func (c *countedStream) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	c.received.Add(uint64(n))
	return n, e
}
func (c *countedStream) Write(b []byte) (int, error) {
	n, e := c.Conn.Write(b)
	c.sent.Add(uint64(n))
	return n, e
}

func (m *ClientManager) peerCurrent(p PeerRule, provider bool) error {
	if provider {
		_, err := m.authorizedPeerService(p)
		return err
	}
	return m.checkConsumerGrant(p)
}
func (m *ClientManager) dialPeerTarget(ctx context.Context, p PeerRule, address string) (net.Conn, error) {
	if p.Protocol != "tcp" {
		return m.exitPolicy(p).Dial(ctx, "tcp", address, net.DefaultResolver, m.dialExitTarget)
	}
	if err := m.checkFixedService(p, address); err != nil {
		return nil, err
	}
	release, err := m.resourceBudget(p).Acquire(model.Stream)
	if err != nil {
		return nil, err
	}
	setup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(setup, "tcp", address)
	if err != nil {
		release()
		return nil, err
	}
	if err = m.checkFixedService(p, address); err != nil {
		c.Close()
		release()
		return nil, err
	}
	return stream.Guard(ctx, c, func() error { return m.checkFixedService(p, address) }, release), nil
}
func (m *ClientManager) servePeerStream(ctx context.Context, p PeerRule, provider bool, carrier net.Conn, id string, protocol peerStreamProtocol) error {
	if err := validateExecution(p); err != nil {
		return err
	}
	current := func() error { return m.peerCurrent(p, provider) }
	if err := current(); err != nil {
		return &peerLocalFailure{err}
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	meter := &countedStream{Conn: carrier}
	guarded := stream.Guard(run, meter, current, nil)
	defer guarded.Close()
	var active atomic.Int64
	var ready atomic.Bool
	var rtt atomic.Int64
	since := time.Now()
	publish := func() {
		if !ready.Load() {
			return
		}
		path := &connectivity.Path{ID: id, Carrier: "HTTPS", Security: protocol.security, Kind: "gateway-relay", ConnectedAt: since, BytesSent: meter.sent.Load(), BytesReceived: meter.received.Load()}
		m.peering.status(PeerStatus{Execution: p.Execution, Negotiated: true, Name: p.Name, Listen: p.Listen, Role: peerRole(p, m.snapshot().NodeID), Rule: p.ID, Revision: p.Revision, State: "ready", Path: path, Active: active.Load(), RTT: float64(rtt.Load()) / 1e6})
	}
	reporterDone := make(chan struct{})
	go func() {
		defer close(reporterDone)
		tick := time.NewTicker(3 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-tick.C:
				publish()
			}
		}
	}()
	defer func() { cancel(); guarded.Close(); <-reporterDone }()
	if provider {
		return protocol.serve(run, guarded, connectivity.StreamServiceOptions{Current: current, Ready: func() { ready.Store(true); publish() }, Dial: func(c context.Context, address string) (net.Conn, error) {
			out, err := m.dialPeerTarget(c, p, address)
			if err != nil {
				return nil, err
			}
			active.Add(1)
			return stream.Guard(c, out, current, func() { active.Add(-1) }), nil
		}})
	}
	client, err := protocol.client(run, guarded)
	if err != nil {
		return err
	}
	clientDone := make(chan struct{})
	go func() { defer close(clientDone); _ = client.Wait(); cancel() }()
	defer func() { client.Close(); <-clientDone }()
	probe := func() error {
		c, stop := context.WithTimeout(run, 8*time.Second)
		defer stop()
		start := time.Now()
		err := client.Probe(c)
		if err == nil {
			rtt.Store(int64(time.Since(start)))
		}
		return err
	}
	if err = probe(); err != nil {
		return err
	}
	var session *access.Session
	var listener net.Listener
	if p.Access.Mode == "port" {
		listener, err = net.Listen("tcp", p.Listen)
	} else {
		session = m.newAccessWithTransport(p, accessTransport{DialTarget: client.Dial})
		listener, err = session.Listen()
	}
	if err != nil {
		return errors.New("本地入口端口无法监听")
	}
	defer listener.Close()
	closeListener := context.AfterFunc(run, func() { listener.Close() })
	defer closeListener()
	if session != nil && session.Spec.Mode == "dns" {
		udp, e := session.ListenDNSPacket()
		if e != nil {
			return e
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = session.ServeDNSUDP(run, udp); cancel() }()
		defer func() { cancel(); udp.Close(); <-done }()
	}
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-tick.C:
				if probe() != nil {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); client.Close(); <-healthDone }()
	ready.Store(true)
	publish()
	slots := make(chan struct{}, 32)
	var workers sync.WaitGroup
	defer func() { cancel(); client.Close(); workers.Wait() }()
	for {
		c, e := listener.Accept()
		if e != nil {
			return e
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer c.Close()
			active.Add(1)
			defer active.Add(-1)
			if session != nil {
				session.Handle(run, c)
				return
			}
			if p.ServicePolicy == nil || current() != nil {
				return
			}
			setup, stop := context.WithTimeout(run, 8*time.Second)
			out, e := client.Dial(setup, p.ServicePolicy.Target)
			stop()
			if e != nil {
				return
			}
			defer out.Close()
			out = stream.Guard(run, out, current, nil)
			defer out.Close()
			stream.Bridge(run, c, out)
		}()
	}
}

// Each protocol implements its handshake and stream semantics. Acquisition,
// current authorization, target policy, accounting and listener lifecycle stay
// in the shared runtime; packet/frame executors remain independent.
type peerStreamProtocol struct {
	security string
	client   func(context.Context, net.Conn) (connectivity.ServiceStreamClient, error)
	serve    func(context.Context, net.Conn, connectivity.StreamServiceOptions) error
}
