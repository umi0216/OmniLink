package mesh

import (
	"sort"
	"sync/atomic"
	"time"
)

// Counters describe this live session only. They are observations, not proof of
// authorization or persistent accounting; a reconnected session starts at zero.
type linkCounters struct {
	started                        time.Time
	rx, tx, rejected, queueDropped atomic.Uint64
}
type LinkMetrics struct {
	ID            string    `json:"id"`
	Provider      bool      `json:"provider"`
	Started       time.Time `json:"started"`
	RXBytes       uint64    `json:"rx_bytes"`
	TXBytes       uint64    `json:"tx_bytes"`
	Rejected      uint64    `json:"rejected"`
	QueuedPackets int       `json:"queued_packets"`
	QueuedBytes   int       `json:"queued_bytes"`
	QueueExpired  uint64    `json:"queue_expired"`
	QueueDropped  uint64    `json:"queue_dropped"`
}
type Metrics struct {
	RouteCache RouteCacheMetrics `json:"route_cache"`
	Links      []LinkMetrics     `json:"links"`
	Unrouted   uint64            `json:"unrouted"`
}

func (r *Router) Metrics() Metrics {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m := Metrics{Links: []LinkMetrics{}, Unrouted: r.unrouted.Load()}
	m.RouteCache = RouteCacheMetrics{Enabled: r.routeCache, Hits: r.cacheCounters.hits.Load(), Misses: r.cacheCounters.misses.Load(), Resets: r.cacheCounters.resets.Load()}
	for _, l := range r.links {
		c := l.counters
		q := l.out.Stats()
		m.Links = append(m.Links, LinkMetrics{ID: l.ID, Provider: l.Provider, Started: c.started, RXBytes: c.rx.Load(), TXBytes: c.tx.Load(), Rejected: c.rejected.Load(), QueueDropped: c.queueDropped.Load() + q.Dropped, QueueExpired: q.Expired, QueuedPackets: q.Packets, QueuedBytes: q.Bytes})
	}
	sort.Slice(m.Links, func(i, j int) bool { return m.Links[i].ID < m.Links[j].ID })
	return m
}
