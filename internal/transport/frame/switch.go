package frame

import (
	"context"
	"errors"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Port is a single authorized session. Routes come from authority, never source
// MAC learning. Return ports get first refusal for established reverse flows.
type Port struct {
	ID, Owner string
	MACs      []MAC
	Endpoint  Endpoint
	Return    bool
	Allow     func([]byte, bool) bool
	Current   func() error
}
type switchPort struct {
	Port
	queue                                          chan []byte
	ctx                                            context.Context
	cancel                                         context.CancelFunc
	done                                           chan struct{}
	once                                           sync.Once
	rxBytes, txBytes, rxFrames, txFrames, rejected atomic.Uint64
}

func (p *switchPort) close() { p.once.Do(func() { p.cancel(); p.Endpoint.Close() }) }

type localFrame struct {
	port *switchPort
	data []byte
}
type Switch struct {
	ctx        context.Context
	cancel     context.CancelFunc
	local      Endpoint
	localQueue chan localFrame
	writerDone chan struct{}
	mu         sync.Mutex
	ports      map[string]*switchPort
	localMACs  map[MAC]bool
	closed     bool
	readerDone chan struct{}
	workers    sync.WaitGroup
	once       sync.Once
	dropped    atomic.Uint64
	tokens     float64
	updated    time.Time
}

// NewSwitch owns one already-managed TAP endpoint. It never bridges a physical
// interface, creates an OS device or forwards an overlay frame to another peer.
func NewSwitch(parent context.Context, local Endpoint, macs []MAC) (*Switch, error) {
	if local == nil || len(macs) == 0 || len(macs) > 32 {
		return nil, errors.New("local frame endpoint and ownership required")
	}
	owned := map[MAC]bool{}
	for _, mac := range macs {
		if mac == (MAC{}) || mac[0]&1 != 0 || owned[mac] {
			return nil, errors.New("invalid local MAC ownership")
		}
		owned[mac] = true
	}
	ctx, cancel := context.WithCancel(parent)
	s := &Switch{ctx: ctx, cancel: cancel, local: local, ports: map[string]*switchPort{}, localMACs: owned, readerDone: make(chan struct{}), localQueue: make(chan localFrame, 64), writerDone: make(chan struct{}), tokens: 100, updated: time.Now()}
	go s.writeLocal()
	go s.readLocal()
	return s, nil
}
func (s *Switch) Attach(port Port) error {
	if port.ID == "" || port.Owner == "" || port.Endpoint == nil || port.Allow == nil || port.Current == nil || len(port.MACs) == 0 || len(port.MACs) > 32 {
		return errors.New("bounded frame session authority required")
	}
	if e := port.Current(); e != nil {
		return e
	}
	macs := map[MAC]bool{}
	for _, mac := range port.MACs {
		if mac == (MAC{}) || mac[0]&1 != 0 || macs[mac] || s.localMACs[mac] {
			return errors.New("invalid remote MAC ownership")
		}
		macs[mac] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ctx.Err() != nil {
		return net.ErrClosed
	}
	if s.ports[port.ID] != nil || len(s.ports) >= 32 {
		return errors.New("frame port occupied or capacity reached")
	}
	for _, other := range s.ports {
		for _, mac := range other.MACs {
			if macs[mac] && (other.Owner != port.Owner || other.Return == port.Return) {
				return errors.New("ambiguous remote MAC route")
			}
		}
	}
	port.MACs = append([]MAC(nil), port.MACs...)
	ctx, cancel := context.WithCancel(s.ctx)
	p := &switchPort{Port: port, queue: make(chan []byte, 64), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	s.ports[port.ID] = p
	s.workers.Add(1)
	go s.runPort(p)
	return nil
}
func (s *Switch) Detach(id string) {
	s.mu.Lock()
	p := s.ports[id]
	delete(s.ports, id)
	s.mu.Unlock()
	if p != nil {
		p.close()
		<-p.done
	}
}
func (s *Switch) runPort(p *switchPort) {
	defer s.workers.Done()
	defer func() {
		s.mu.Lock()
		if s.ports[p.ID] == p {
			delete(s.ports, p.ID)
		}
		s.mu.Unlock()
	}()
	defer close(p.done)
	stop := context.AfterFunc(p.ctx, func() { p.Endpoint.Close() })
	defer stop()
	reader := make(chan struct{})
	go func() {
		defer close(reader)
		defer p.close()
		for {
			f, e := p.Endpoint.ReadFrame()
			if e != nil {
				return
			}
			eth, ok := Parse(f)
			// Split horizon: received frames only reach the local TAP. Never peers.
			if !ok || !containsMAC(p.MACs, eth.Source) || (!s.localMACs[eth.Destination] && eth.Destination[0]&1 == 0) || p.Current() != nil || !p.Allow(f, false) {
				s.dropped.Add(1)
				p.rejected.Add(1)
				continue
			}
			select {
			case s.localQueue <- localFrame{p, append([]byte(nil), f...)}:
			default:
				s.dropped.Add(1)
			}
		}
	}()
	defer func() { p.close(); <-reader }()
	for {
		select {
		case <-p.ctx.Done():
			return
		case f := <-p.queue:
			// Authority is rechecked after queueing as well as at ingress.
			if p.Current() != nil {
				return
			}
			if e := p.Endpoint.WriteFrame(f); e != nil {
				return
			}
			p.txBytes.Add(uint64(len(f)))
			p.txFrames.Add(1)
		}
	}
}
func containsMAC(macs []MAC, mac MAC) bool {
	for _, v := range macs {
		if mac == v {
			return true
		}
	}
	return false
}
func (s *Switch) readLocal() {
	defer close(s.readerDone)
	defer s.cancel()
	defer s.local.Close()
	stop := context.AfterFunc(s.ctx, func() { s.local.Close() })
	defer stop()
	for {
		f, e := s.local.ReadFrame()
		if e != nil {
			return
		}
		eth, ok := Parse(f)
		if !ok || !s.localMACs[eth.Source] {
			s.dropped.Add(1)
			continue
		}
		s.mu.Lock()
		multicast := eth.Destination[0]&1 != 0
		if multicast {
			now := time.Now()
			s.tokens = min(100, s.tokens+now.Sub(s.updated).Seconds()*100)
			s.updated = now
			if s.tokens < 1 {
				s.mu.Unlock()
				s.dropped.Add(1)
				continue
			}
			s.tokens--
		}
		ports := make([]*switchPort, 0, len(s.ports))
		for _, p := range s.ports {
			if multicast || containsMAC(p.MACs, eth.Destination) {
				ports = append(ports, p)
			}
		}
		s.mu.Unlock()
		sort.Slice(ports, func(i, j int) bool {
			if ports[i].Return != ports[j].Return {
				return ports[i].Return
			}
			return ports[i].ID < ports[j].ID
		})
		sent := map[string]bool{}
		queueDropped := false
		for _, p := range ports {
			if sent[p.Owner] || p.ctx.Err() != nil || p.Current() != nil || !p.Allow(f, true) {
				continue
			}
			select {
			case p.queue <- append([]byte(nil), f...):
				sent[p.Owner] = true
			default:
				s.dropped.Add(1)
				queueDropped = true
			}
			if !multicast {
				break
			}
		}
		if len(sent) == 0 && !queueDropped {
			s.dropped.Add(1)
		}
	}
}
func (s *Switch) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.cancel()
		ports := make([]*switchPort, 0, len(s.ports))
		for _, p := range s.ports {
			ports = append(ports, p)
		}
		s.mu.Unlock()
		s.local.Close()
		for _, p := range ports {
			p.close()
		}
		<-s.readerDone
		<-s.writerDone
		s.workers.Wait()
	})
	return nil
}
func (s *Switch) Dropped() uint64 { return s.dropped.Load() }

func (s *Switch) writeLocal() {
	defer close(s.writerDone)
	defer s.cancel()
	for {
		select {
		case <-s.ctx.Done():
			return
		case item := <-s.localQueue:
			if item.port.ctx.Err() != nil || item.port.Current() != nil {
				s.dropped.Add(1)
				continue
			}
			if e := s.local.WriteFrame(item.data); e != nil {
				return
			}
			item.port.rxBytes.Add(uint64(len(item.data)))
			item.port.rxFrames.Add(1)
		}
	}
}

func (s *Switch) Links() int             { s.mu.Lock(); defer s.mu.Unlock(); return len(s.ports) }
func (s *Switch) HasLink(id string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.ports[id] != nil }
func (s *Switch) Err() error             { return s.ctx.Err() }

type LinkMetrics struct {
	ID       string `json:"id"`
	RXBytes  uint64 `json:"rx_bytes"`
	TXBytes  uint64 `json:"tx_bytes"`
	RXFrames uint64 `json:"rx_frames"`
	TXFrames uint64 `json:"tx_frames"`
	Rejected uint64 `json:"rejected"`
}

func (s *Switch) Metrics() []LinkMetrics {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LinkMetrics, 0, len(s.ports))
	for _, p := range s.ports {
		out = append(out, LinkMetrics{p.ID, p.rxBytes.Load(), p.txBytes.Load(), p.rxFrames.Load(), p.txFrames.Load(), p.rejected.Load()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
