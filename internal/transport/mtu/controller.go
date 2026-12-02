// Package mtu adapts datagram packetization without changing inner IP packets.
// The framing is an explicitly negotiated carrier, not standard WireGuard UDP.
package mtu

import "time"

const Base = 512
const Ceiling = 1400
const MaximumRecord = 2048
const overhead = 32
const probeTimeout = 2 * time.Second

type discovery struct {
	current, upper, misses int
	healthy                bool
	search                 bool
	resetAt                time.Time
	recoveries             uint64
}

func newDiscovery() discovery { return discovery{current: Base, upper: Ceiling} }
func (d *discovery) target(now time.Time) int {
	if !d.resetAt.IsZero() && now.Sub(d.resetAt) >= time.Minute {
		d.upper = Ceiling
		d.resetAt = now
	}
	if d.healthy && d.search && d.upper-d.current >= 32 {
		d.search = false
		if d.current == Base && d.upper == Ceiling {
			return Ceiling
		}
		return ((d.current + d.upper) / 2) / 16 * 16
	}
	d.search = true
	return d.current
}
func (d *discovery) result(size int, ok bool, now time.Time) {
	if ok {
		d.healthy = true
		if size >= d.current {
			d.current = size
			d.misses = 0
		}
		return
	}
	if size > d.current {
		d.upper = size - 1
		d.resetAt = now
		return
	}
	d.misses++
	if d.misses >= 2 {
		if d.current > Base {
			d.recoveries++
		}
		d.current, d.upper, d.misses = Base, Ceiling, 0
		d.healthy = false
		d.search = false
		d.resetAt = now
	}
}
