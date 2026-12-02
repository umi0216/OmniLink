// Package mesh dispatches native packets across independently authorized peer
// sessions. It never allocates addresses, changes routes, or terminates TCP/UDP.
package mesh

import (
	"context"
	"errors"
	"golang.org/x/time/rate"
	"log/slog"
	"net/netip"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/pathquality"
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
	Hops       []string
	BaseMetric int
	Health     *pathquality.History
	Peer       string
	Profile    string
	// Prefixes are copied from the trusted negotiated source/target policy.
	Prefixes []string
	prefixes []netip.Prefix
	ID       string
	Provider bool
	Endpoint packet.Endpoint
	Guard    *packet.NativeGuard
	counters *linkCounters
	done     chan struct{}
	out      *qos.Queue
}
type Router struct {
	routeCache    bool
	routeEpoch    uint64
	cacheCounters routeCacheCounters
	mu            sync.RWMutex
	device        packet.Endpoint
	links         map[string]*Link
	unrouted      atomic.Uint64
	stopped       bool
	qos           qos.Config
	routes        []routeCandidate
	preferences   []Preference
	selection     pathquality.Config
	selected      map[string]routeChoice
	now           func() time.Time
}

func New(device packet.Endpoint) *Router { r, _ := NewWithQoS(device, qos.Config{}); return r }
func NewWithQoS(device packet.Endpoint, c qos.Config) (*Router, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &Router{device: device, links: map[string]*Link{}, qos: c.Normalized(), selection: pathquality.Config{}.Normalized(), selected: map[string]routeChoice{}, now: time.Now}, nil
}

func (r *Router) QoS() qos.Config { return r.qos }

// Rebuilt only on topology changes. Packet dispatch allocates no candidate list.
func (r *Router) rebuild() { r.rebuildRoutes() }

func (r *Router) Close() error {
	r.mu.Lock()
	r.stopped = true
	links := r.links
	r.links = map[string]*Link{}
	r.routes = nil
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
	var cache routeCache
	for {
		b, err := r.device.ReadPacket()
		if err != nil {
			return err
		}
		r.mu.RLock()
		routes := r.routes
		cached, epoch := r.routeCache, r.routeEpoch
		r.mu.RUnlock()
		f, valid := packet.ParseNativeOptions(b, true)
		if !valid {
			r.unrouted.Add(1)
			continue
		}
		key := qos.Key{Source: f.Source, Destination: f.Destination, SourcePort: f.SourcePort, DestinationPort: f.DestinationPort, Protocol: f.Protocol}
		if cached {
			routes = cache.lookup(f.Destination, epoch, routes, time.Now(), &r.cacheCounters)
		} else if cache.entries != nil {
			cache = routeCache{}
		}
		matched := false
		for _, route := range routes {
			l := route.link
			if !route.prefix.Contains(f.Destination) {
				continue
			}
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
func (r *Router) Attach(ctx context.Context, l Link) (result error) {
	if l.ID == "" || l.Endpoint == nil || l.Guard == nil {
		return errors.New("authenticated guarded Mesh link required")
	}
	l.Hops = append([]string(nil), l.Hops...)
	set, err := model.ParseSourceSet(l.Prefixes)
	if err != nil {
		return errors.New("trusted route prefixes required")
	}
	for _, text := range set.Prefixes() {
		l.prefixes = append(l.prefixes, netip.MustParsePrefix(text))
	}
	l.counters = &linkCounters{started: time.Now().UTC()}
	l.done = make(chan struct{})
	l.out, _ = qos.New(r.qos)
	r.mu.Lock()
	if r.stopped || r.links[l.ID] != nil || len(r.links) >= 256 || len(r.routes)+len(l.prefixes) > 4096 {
		r.mu.Unlock()
		l.Endpoint.Close()
		return errors.New("Mesh router stopped or duplicate session")
	}
	r.links[l.ID] = &l
	r.rebuild()
	r.mu.Unlock()
	slog.Info("mesh link attached", "rule", l.ID, "started", l.counters.started, "provider", l.Provider, "peer", l.Peer, "profile", l.Profile)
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
		q := l.out.Stats()
		slog.Info("mesh link detached", "rule", l.ID, "started", l.counters.started, "provider", l.Provider, "rx_bytes", l.counters.rx.Load(), "tx_bytes", l.counters.tx.Load(), "rejected", l.counters.rejected.Load(), "queue_dropped", q.Dropped+l.counters.queueDropped.Load(), "queue_expired", q.Expired, "error", result)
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
