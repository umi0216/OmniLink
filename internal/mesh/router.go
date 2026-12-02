// Package mesh dispatches native packets across independently authorized peer
// sessions. It never allocates addresses, changes routes, or terminates TCP/UDP.
package mesh

import (
	"context"
	"errors"
	"golang.org/x/time/rate"
	"sort"
	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/qos"
	"sync"
	"sync/atomic"
	"time"
)

// EndpointError identifies a failed peer carrier independently of a local
// interface, authorization or attachment failure. Callers can retry another
// network path without treating local policy changes as network outages.
type EndpointError struct{ Err error }

func (e *EndpointError) Error() string { return e.Err.Error() }
func (e *EndpointError) Unwrap() error { return e.Err }

type Link struct {
	ID       string
	Provider bool
	Endpoint packet.Endpoint
	Guard    *packet.NativeGuard
	counters *linkCounters
	done     chan struct{}
	out      *qos.Queue
}
type Router struct {
	mu       sync.RWMutex
	device   packet.Endpoint
	links    map[string]*Link
	unrouted atomic.Uint64
	stopped  bool
	ordered  []*Link
	qos      qos.Config
}

func New(device packet.Endpoint) *Router { r, _ := NewWithQoS(device, qos.Config{}); return r }
func NewWithQoS(device packet.Endpoint, c qos.Config) (*Router, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &Router{device: device, links: map[string]*Link{}, qos: c.Normalized()}, nil
}

func (r *Router) QoS() qos.Config { return r.qos }

// Rebuilt only on topology changes. Packet dispatch allocates no candidate list.
func (r *Router) rebuild() {
	links := make([]*Link, 0, len(r.links))
	for _, l := range r.links {
		links = append(links, l)
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].Provider != links[j].Provider {
			return links[i].Provider
		}
		return links[i].ID < links[j].ID
	})
	r.ordered = links
}
func (r *Router) Close() error {
	r.mu.Lock()
	r.stopped = true
	links := r.links
	r.links = map[string]*Link{}
	r.ordered = nil
	r.mu.Unlock()
	for _, link := range links {
		link.Endpoint.Close()
	}
	return r.device.Close()
}
func (r *Router) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { r.Close() })
	defer stop()
	defer r.Close()
	for {
		b, err := r.device.ReadPacket()
		if err != nil {
			return err
		}
		r.mu.RLock()
		links := r.ordered
		r.mu.RUnlock()
		f, valid := packet.ParseNative(b)
		if !valid {
			r.unrouted.Add(1)
			continue
		}
		key := qos.Key{Source: f.Source, Destination: f.Destination, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, Protocol: f.Protocol}
		matched := false
		for _, l := range links {
			if l.Guard.Check(b, !l.Provider) {
				matched = true
				l.out.Push(key, b)
				break
			}
		}
		if !matched {
			r.unrouted.Add(1)
		}
	}
}

// Attach owns this endpoint until it closes; duplicate session IDs fail closed.
// Canceling one link does not close the shared TUN or unrelated peer sessions.
func (r *Router) Attach(ctx context.Context, l Link) error {
	if l.ID == "" || l.Endpoint == nil || l.Guard == nil {
		return errors.New("authenticated guarded Mesh link required")
	}
	l.counters = &linkCounters{started: time.Now().UTC()}
	l.done = make(chan struct{})
	l.out, _ = qos.New(r.qos)
	r.mu.Lock()
	if r.stopped || r.links[l.ID] != nil {
		r.mu.Unlock()
		l.Endpoint.Close()
		return errors.New("Mesh router stopped or duplicate session")
	}
	r.links[l.ID] = &l
	r.rebuild()
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		if r.links[l.ID] == &l {
			delete(r.links, l.ID)
			r.rebuild()
		}
		r.mu.Unlock()
		l.Endpoint.Close()
		l.out.Close()
		close(l.done)
	}()
	writerDone := make(chan struct{})
	writerCtx, cancelWriter := context.WithCancel(ctx)
	var limiter *rate.Limiter
	if r.qos.BytesPerSecond > 0 {
		limiter = rate.NewLimiter(rate.Limit(r.qos.BytesPerSecond), r.qos.BurstBytes)
	}
	go func() {
		defer close(writerDone)
		for {
			item, err := l.out.Next(writerCtx)
			if err != nil {
				return
			}
			sendCtx := writerCtx
			cancel := func() {}
			if r.qos.DelayMS > 0 {
				sendCtx, cancel = context.WithDeadline(writerCtx, item.Enqueued.Add(time.Duration(r.qos.DelayMS)*time.Millisecond))
			}
			if limiter != nil {
				err = limiter.WaitN(sendCtx, len(item.Data))
			}
			cancel()
			if err != nil || r.qos.DelayMS > 0 && time.Since(item.Enqueued) > time.Duration(r.qos.DelayMS)*time.Millisecond {
				if writerCtx.Err() != nil {
					return
				}
				l.counters.queueDropped.Add(1)
				continue
			}
			// This check is deliberately after shaping, at the actual data boundary.
			if !l.Guard.Allow(item.Data, !l.Provider) {
				l.counters.rejected.Add(1)
				continue
			}
			if err = l.Endpoint.WritePacket(item.Data); err != nil {
				l.Endpoint.Close()
				return
			}
			l.counters.tx.Add(uint64(len(item.Data)))
		}
	}()
	defer func() { cancelWriter(); l.out.Close(); l.Endpoint.Close(); <-writerDone }()
	stop := context.AfterFunc(ctx, func() { l.Endpoint.Close() })
	defer stop()
	for {
		b, err := l.Endpoint.ReadPacket()
		if err != nil {
			r.mu.RLock()
			stopped := r.stopped
			r.mu.RUnlock()
			if stopped || ctx.Err() != nil {
				return err
			}
			return &EndpointError{Err: err}
		}
		if !l.Guard.Allow(b, l.Provider) {
			l.counters.rejected.Add(1)
			continue
		}
		if err = r.device.WritePacket(b); err != nil {
			return err
		}
		l.counters.rx.Add(uint64(len(b)))
	}
}
func (r *Router) Links() int { r.mu.RLock(); defer r.mu.RUnlock(); return len(r.links) }

func (r *Router) HasLink(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.links[id] != nil
}
