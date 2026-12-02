// Package transit forwards only explicitly paired, authorized packet segments.
// It has no host network endpoint, address allocator, or implicit IP routing.
package transit

import (
	"context"
	"errors"
	"golang.org/x/time/rate"
	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/qos"
	"sync"
	"sync/atomic"
	"time"
)

type Leg struct {
	Endpoint packet.Endpoint
	Guard    *packet.NativeGuard
}
type Stats struct {
	Forwarded  uint64 `json:"forwarded"`
	Denied     uint64 `json:"denied"`
	TTLExpired uint64 `json:"ttl_expired"`
	Dropped    uint64 `json:"dropped"`
}
type counters struct{ forwarded, denied, ttl, dropped atomic.Uint64 }
type pair struct {
	legs    [2]*Leg
	queues  [2]*qos.Queue
	config  qos.Config
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	ready   chan struct{}
	started bool
	closing sync.Once
	finish  sync.Once
	stats   counters
}
type Hub struct {
	mu    sync.Mutex
	pairs map[string]*pair
}

func New() *Hub { return &Hub{pairs: map[string]*pair{}} }
func (h *Hub) Ready(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.pairs[key]
	return p != nil && p.started && p.ctx.Err() == nil
}
func (h *Hub) Snapshot(key string) Stats {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.pairs[key]
	if p == nil {
		return Stats{}
	}
	return Stats{p.stats.forwarded.Load(), p.stats.denied.Load(), p.stats.ttl.Load(), p.stats.dropped.Load()}
}
func (h *Hub) stop(p *pair) {
	h.mu.Lock()
	p.cancel()
	legs, queues, started := p.legs, p.queues, p.started
	h.mu.Unlock()
	// Never close a transport while holding the hub-wide admission lock.
	p.closing.Do(func() {
		for i, l := range legs {
			if l != nil {
				l.Endpoint.Close()
			}
			if queues[i] != nil {
				queues[i].Close()
			}
		}
	})
	if !started {
		p.finish.Do(func() { close(p.done) })
	}
}

// Join owns the endpoint until the pair has closed and its workers have joined.
// side 0 is the previous hop and side 1 the next hop in an immutable path.
func (h *Hub) Join(ctx context.Context, key string, side int, leg Leg, c qos.Config) error {
	if key == "" || len(key) > 256 || side < 0 || side > 1 || leg.Endpoint == nil || leg.Guard == nil || c.Validate() != nil {
		return errors.New("authorized transit leg required")
	}
	defer leg.Endpoint.Close()
	h.mu.Lock()
	p := h.pairs[key]
	if p == nil {
		if len(h.pairs) >= 64 {
			h.mu.Unlock()
			return errors.New("transit pair limit")
		}
		run, cancel := context.WithCancel(context.Background())
		p = &pair{ctx: run, cancel: cancel, done: make(chan struct{}), ready: make(chan struct{}), config: c.Normalized()}
		h.pairs[key] = p
	}
	if p.ctx.Err() != nil || p.legs[side] != nil || p.config != c.Normalized() {
		h.mu.Unlock()
		return errors.New("transit pair closed, duplicate or mismatched policy")
	}
	p.legs[side] = &leg
	p.queues[side], _ = qos.New(c)
	if p.legs[0] != nil && p.legs[1] != nil {
		p.started = true
		close(p.ready)
		go h.run(p)
	}
	h.mu.Unlock()
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	// Setup timeout only applies until both authenticated legs have arrived.
	ready := p.ready
	for {
		select {
		case <-p.done:
			h.mu.Lock()
			if h.pairs[key] == p {
				delete(h.pairs, key)
			}
			h.mu.Unlock()
			return errors.New("transit path closed")
		case <-ctx.Done():
			h.stop(p)
			<-p.done
			h.mu.Lock()
			if h.pairs[key] == p {
				delete(h.pairs, key)
			}
			h.mu.Unlock()
			return ctx.Err()
		case <-ready:
			timer.Stop()
			ready = nil
		case <-timer.C:
			h.mu.Lock()
			started := p.started
			h.mu.Unlock()
			if !started {
				h.stop(p)
			}
		}
	}
}

func (h *Hub) run(p *pair) {
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer h.stop(p)
			for {
				b, e := p.legs[i].Endpoint.ReadPacket()
				if e != nil {
					return
				}
				if !p.legs[i].Guard.Allow(b, i == 0) {
					p.stats.denied.Add(1)
					continue
				}
				f, ok := packet.ParseNativeOptions(b, true)
				if !ok {
					p.stats.denied.Add(1)
					continue
				}
				if !decrement(b) {
					p.stats.ttl.Add(1)
					continue
				}
				key := qos.Key{Source: f.Source, Destination: f.Destination, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, Protocol: f.Protocol}
				if !p.queues[1-i].Push(key, b) {
					p.stats.dropped.Add(1)
				}
			}
		}()
		go func() {
			defer wg.Done()
			defer h.stop(p)
			var limiter *rate.Limiter
			if p.config.BytesPerSecond > 0 {
				limiter = rate.NewLimiter(rate.Limit(p.config.BytesPerSecond), p.config.BurstBytes)
			}
			for {
				item, e := p.queues[i].Next(p.ctx)
				if e != nil {
					return
				}
				send, cancel := context.WithCancel(p.ctx)
				if p.config.DelayMS > 0 {
					cancel()
					send, cancel = context.WithDeadline(p.ctx, item.Enqueued.Add(time.Duration(p.config.DelayMS)*time.Millisecond))
				}
				if limiter != nil {
					e = limiter.WaitN(send, len(item.Data))
				}
				cancel()
				if e != nil || p.config.DelayMS > 0 && time.Since(item.Enqueued) > time.Duration(p.config.DelayMS)*time.Millisecond {
					p.stats.dropped.Add(1)
					if p.ctx.Err() != nil {
						return
					}
					continue
				}
				if !p.legs[1-i].Guard.Check(item.Data, 1-i == 0) || !p.legs[i].Guard.Allow(item.Data, i == 1) {
					p.stats.denied.Add(1)
					continue
				}
				if e = p.legs[i].Endpoint.WritePacket(item.Data); e != nil {
					return
				}
				p.stats.forwarded.Add(1)
			}
		}()
	}
	wg.Wait()
	p.finish.Do(func() { close(p.done) })
}

// Input was validated by NativeGuard and ParseNativeOptions. Routers decrement
// IP hop limits, preserving endpoints and transport checksums. TTL expiry drops;
// this does not fabricate an endpoint-authorized ICMP error from a router.
func decrement(b []byte) bool {
	if b[0]>>4 == 6 {
		if b[7] <= 1 {
			return false
		}
		b[7]--
		return true
	}
	if b[8] <= 1 {
		return false
	}
	b[8]--
	b[10], b[11] = 0, 0
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	sum = ^sum
	b[10], b[11] = byte(sum>>8), byte(sum)
	return true
}
