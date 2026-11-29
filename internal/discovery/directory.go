// Package discovery stores expiring online observations, never permissions or
// consensus state. Callers authenticate the origin before accepting a batch.
package discovery

import (
	"errors"
	"sort"
	"sync"
	"time"
)

type Record[T any] struct {
	Report T         `json:"report"`
	Seen   time.Time `json:"seen"`
}
type Batch[T any] struct {
	Boot     time.Time            `json:"boot"`
	Sequence uint64               `json:"sequence"`
	Until    time.Time            `json:"until"`
	Nodes    map[string]Record[T] `json:"nodes"`
}
type entry[T any] struct {
	batch     Batch[T]
	deadlines map[string]time.Time
	expires   time.Time
}
type Directory[T any] struct {
	mu      sync.Mutex
	ttl     time.Duration
	origins map[string]entry[T]
}

func New[T any](ttl time.Duration) *Directory[T] {
	return &Directory[T]{ttl: ttl, origins: map[string]entry[T]{}}
}
func (d *Directory[T]) Accept(origin string, b Batch[T], now time.Time) error {
	if origin == "" || d.ttl <= 0 || len(b.Nodes) > 4096 || b.Sequence == 0 || b.Boot.After(now.Add(5*time.Second)) || b.Until.After(now.Add(10*time.Minute)) || !b.Until.After(now) {
		return errors.New("invalid presence batch")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, old := range d.origins {
		if !now.Before(old.expires) {
			delete(d.origins, id)
		}
	}
	old, exists := d.origins[origin]
	if exists && (b.Boot.Before(old.batch.Boot) || (b.Boot.Equal(old.batch.Boot) && b.Sequence <= old.batch.Sequence)) {
		return errors.New("stale presence batch")
	}
	if !exists && len(d.origins) >= 4096 {
		return errors.New("presence origin limit reached")
	}
	copy := Batch[T]{Boot: b.Boot, Sequence: b.Sequence, Until: b.Until, Nodes: map[string]Record[T]{}}
	deadlines := map[string]time.Time{}
	for node, record := range b.Nodes {
		if record.Seen.After(now.Add(5*time.Second)) || now.Sub(record.Seen) >= d.ttl {
			continue
		}
		remaining := record.Seen.Add(d.ttl).Sub(now)
		if remaining > d.ttl {
			remaining = d.ttl
		}
		if lease := b.Until.Sub(now); lease < remaining {
			remaining = lease
		}
		deadline := now.Add(remaining)
		if previous, ok := old.batch.Nodes[node]; ok && !record.Seen.After(previous.Seen) && deadline.After(old.deadlines[node]) {
			deadline = old.deadlines[node]
		}
		copy.Nodes[node] = record
		deadlines[node] = deadline
	}
	d.origins[origin] = entry[T]{batch: copy, deadlines: deadlines, expires: now.Add(b.Until.Sub(now))}
	return nil
}
func (d *Directory[T]) Sources(node string, now time.Time) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []string{}
	for origin, e := range d.origins {
		if until, ok := e.deadlines[node]; ok && now.Before(until) && now.Before(e.expires) && now.Before(e.batch.Until) {
			out = append(out, origin)
		}
	}
	sort.Strings(out)
	return out
}
