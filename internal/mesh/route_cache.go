package mesh

import (
	"net/netip"
	"sync/atomic"
	"time"
)

const routeCacheDestinations = 512
const routeCacheCandidates = 65536

type RouteCacheMetrics struct {
	Enabled bool   `json:"enabled"`
	Hits    uint64 `json:"hits"`
	Misses  uint64 `json:"misses"`
	Resets  uint64 `json:"resets"`
}
type routeCacheCounters struct{ hits, misses, resets atomic.Uint64 }
type cachedCandidates struct {
	routes []routeCandidate
	until  time.Time
}

// Owned by the packet dispatch loop, scoped to one Router/network domain.
// This caches prefix classification only, never a selected link, permission,
// source address or return association. Every candidate still runs its guard.
type routeCache struct {
	epoch      uint64
	entries    map[netip.Addr]cachedCandidates
	candidates int
}

func (c *routeCache) reset(epoch uint64, stats *routeCacheCounters) {
	c.entries = make(map[netip.Addr]cachedCandidates)
	c.candidates = 0
	c.epoch = epoch
	stats.resets.Add(1)
}
func (c *routeCache) lookup(dst netip.Addr, epoch uint64, routes []routeCandidate, now time.Time, stats *routeCacheCounters) []routeCandidate {
	if c.entries == nil || c.epoch != epoch {
		c.reset(epoch, stats)
	}
	if entry, ok := c.entries[dst]; ok {
		if now.Before(entry.until) {
			stats.hits.Add(1)
			return entry.routes
		}
		c.candidates -= len(entry.routes)
		delete(c.entries, dst)
	}
	stats.misses.Add(1)
	n := 0
	for _, r := range routes {
		if r.prefix.Contains(dst) {
			n++
		}
	}
	if len(c.entries) >= routeCacheDestinations || c.candidates+n > routeCacheCandidates {
		c.reset(epoch, stats)
	}
	matched := make([]routeCandidate, 0, n)
	for _, r := range routes {
		if r.prefix.Contains(dst) {
			matched = append(matched, r)
		}
	}
	c.entries[dst] = cachedCandidates{matched, now.Add(30 * time.Second)}
	c.candidates += n
	return matched
}

// Toggle independently of transport and QoS. Turning it off retires all cached
// entries on the next packet; neither direction changes authorization semantics.
func (r *Router) SetRouteCache(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.routeCache != enabled {
		r.routeCache = enabled
		r.routeEpoch++
	}
}
