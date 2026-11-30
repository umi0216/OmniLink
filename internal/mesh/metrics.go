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
	ID           string    `json:"id"`
	Provider     bool      `json:"provider"`
	Started      time.Time `json:"started"`
	RXBytes      uint64    `json:"rx_bytes"`
	TXBytes      uint64    `json:"tx_bytes"`
	Rejected     uint64    `json:"rejected"`
	QueueDropped uint64    `json:"queue_dropped"`
}
type Metrics struct {
	Links    []LinkMetrics `json:"links"`
	Unrouted uint64        `json:"unrouted"`
}

func (r *Router) Metrics() Metrics {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m := Metrics{Links: []LinkMetrics{}, Unrouted: r.unrouted.Load()}
	for _, l := range r.links {
		c := l.counters
		m.Links = append(m.Links, LinkMetrics{ID: l.ID, Provider: l.Provider, Started: c.started, RXBytes: c.rx.Load(), TXBytes: c.tx.Load(), Rejected: c.rejected.Load(), QueueDropped: c.queueDropped.Load()})
	}
	sort.Slice(m.Links, func(i, j int) bool { return m.Links[i].ID < m.Links[j].ID })
	return m
}
