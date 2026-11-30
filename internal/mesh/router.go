// Package mesh dispatches native packets across independently authorized peer
// sessions. It never allocates addresses, changes routes, or terminates TCP/UDP.
package mesh

import (
	"context"
	"errors"
	"sort"
	"stunturn/internal/transport/packet"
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
	out      chan []byte
}
type Router struct {
	mu       sync.RWMutex
	device   packet.Endpoint
	links    map[string]*Link
	unrouted atomic.Uint64
	stopped  bool
}

func New(device packet.Endpoint) *Router { return &Router{device: device, links: map[string]*Link{}} }
func (r *Router) Close() error {
	r.mu.Lock()
	r.stopped = true
	links := r.links
	r.links = map[string]*Link{}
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
		links := make([]*Link, 0, len(r.links))
		for _, l := range r.links {
			links = append(links, l)
		}
		r.mu.RUnlock()
		// Responses stay on the provider session that admitted the request. Only
		// otherwise eligible consumer sessions may initiate a fresh local flow.
		sort.Slice(links, func(i, j int) bool {
			if links[i].Provider != links[j].Provider {
				return links[i].Provider
			}
			return links[i].ID < links[j].ID
		})
		matched := false
		for _, l := range links {
			if l.Guard.Allow(b, !l.Provider) {
				matched = true
				select {
				case l.out <- b:
				default:
					l.counters.queueDropped.Add(1)
				}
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
	l.out = make(chan []byte, 64)
	r.mu.Lock()
	if r.stopped || r.links[l.ID] != nil {
		r.mu.Unlock()
		l.Endpoint.Close()
		return errors.New("Mesh router stopped or duplicate session")
	}
	r.links[l.ID] = &l
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		if r.links[l.ID] == &l {
			delete(r.links, l.ID)
		}
		r.mu.Unlock()
		l.Endpoint.Close()
		close(l.done)
	}()
	writerDone := make(chan struct{})
	stopWriter := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-stopWriter:
				return
			case b := <-l.out:
				if !l.Guard.Allow(b, !l.Provider) {
					l.counters.rejected.Add(1)
					continue
				}
				if err := l.Endpoint.WritePacket(b); err != nil {
					l.Endpoint.Close()
					return
				}
				l.counters.tx.Add(uint64(len(b)))
			}
		}
	}()
	defer func() { close(stopWriter); l.Endpoint.Close(); <-writerDone }()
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
