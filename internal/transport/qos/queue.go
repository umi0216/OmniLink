// Package qos provides bounded local scheduling. It never grants permission;
// callers must revalidate queued packets at their actual send boundary.
package qos

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

type Config struct {
	Mode           string `json:"mode,omitempty"`
	Packets        int    `json:"packets,omitempty"`
	Bytes          int    `json:"bytes,omitempty"`
	Flows          int    `json:"flows,omitempty"`
	PerFlow        int    `json:"per_flow,omitempty"`
	DelayMS        int    `json:"delay_ms,omitempty"`
	BurstBytes     int    `json:"burst_bytes,omitempty"`
	BytesPerSecond int64  `json:"bytes_per_second,omitempty"`
}

func (c Config) Normalized() Config {
	if c.BurstBytes == 0 {
		c.BurstBytes = 1280
	}
	if c.Mode == "" {
		c.Mode = "fifo"
	}
	if c.Packets == 0 {
		c.Packets = 64
	}
	if c.Bytes == 0 {
		c.Bytes = c.Packets * 1280
	}
	if c.Flows == 0 {
		c.Flows = 64
	}
	if c.PerFlow == 0 {
		c.PerFlow = 32
	}
	return c
}
func (c Config) Validate() error {
	c = c.Normalized()
	if (c.Mode != "fifo" && c.Mode != "fair") || c.Packets < 2 || c.Packets > 4096 || c.Bytes < 1280 || c.Bytes > 16<<20 || c.Flows < 1 || c.Flows > 1024 || c.PerFlow < 1 || c.PerFlow > 4096 || c.BurstBytes < 1280 || c.BurstBytes > 1<<20 || c.DelayMS < 0 || c.DelayMS > 10000 || c.BytesPerSecond < 0 || c.BytesPerSecond > 1<<40 || c.BytesPerSecond > 0 && c.BytesPerSecond < 1280 {
		return errors.New("invalid QoS mode or queue/rate budget")
	}
	return nil
}

type Key struct {
	Source, Destination         netip.Addr
	SourcePort, DestinationPort uint16
	Protocol                    byte
}
type Item struct {
	Data     []byte
	Enqueued time.Time
}
type flow struct {
	key            Key
	items          []Item
	bytes, deficit int
	turn           *list.Element
}
type Stats struct {
	Packets int    `json:"queued_packets"`
	Bytes   int    `json:"queued_bytes"`
	Flows   int    `json:"queued_flows"`
	Dropped uint64 `json:"dropped"`
	Expired uint64 `json:"expired"`
}
type Queue struct {
	mu     sync.Mutex
	config Config
	flows  map[Key]*flow
	active list.List
	wake   chan struct{}
	done   chan struct{}
	closed bool
	stats  Stats
}

func New(c Config) (*Queue, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &Queue{config: c.Normalized(), flows: map[Key]*flow{}, wake: make(chan struct{}, 1), done: make(chan struct{})}, nil
}
func (q *Queue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		q.flows = map[Key]*flow{}
		q.active.Init()
		q.stats.Packets = 0
		q.stats.Bytes = 0
		close(q.done)
	}
}
func (q *Queue) Stats() Stats {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.stats
	s.Flows = len(q.flows)
	return s
}

// Push transfers ownership only when it returns true. Fair mode can evict the
// tail of a longer flow to admit an interactive flow into a saturated queue.
func (q *Queue) Push(k Key, b []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	if q.config.Mode == "fifo" {
		k = Key{}
	}
	f := q.flows[k]
	if len(b) == 0 || len(b) > 65535 || len(b) > q.config.Bytes || f == nil && len(q.flows) >= q.config.Flows || q.config.Mode == "fair" && f != nil && len(f.items) >= q.config.PerFlow {
		q.stats.Dropped++
		return false
	}
	for q.stats.Packets >= q.config.Packets || q.stats.Bytes+len(b) > q.config.Bytes {
		var victim *flow
		if q.config.Mode == "fair" {
			own := 0
			if f != nil {
				own = len(f.items)
			}
			for _, v := range q.flows {
				if len(v.items) > own+1 && (victim == nil || v.bytes > victim.bytes) {
					victim = v
				}
			}
		}
		if victim == nil {
			q.stats.Dropped++
			return false
		}
		i := len(victim.items) - 1
		n := len(victim.items[i].Data)
		victim.items[i] = Item{}
		victim.items = victim.items[:i]
		victim.bytes -= n
		q.stats.Bytes -= n
		q.stats.Packets--
		q.stats.Dropped++
	}
	if f == nil {
		f = &flow{key: k}
		f.turn = q.active.PushBack(f)
		q.flows[k] = f
	}
	f.items = append(f.items, Item{Data: b, Enqueued: time.Now()})
	f.bytes += len(b)
	q.stats.Bytes += len(b)
	q.stats.Packets++
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}
func (q *Queue) pop() (Item, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed && q.active.Len() > 0 {
		f := q.active.Front().Value.(*flow)
		v := f.items[0]
		if q.config.Mode == "fair" && f.deficit < len(v.Data) {
			f.deficit += 1280
			q.active.MoveToBack(f.turn)
			continue
		}
		f.items[0] = Item{}
		f.items = f.items[1:]
		f.bytes -= len(v.Data)
		if q.config.Mode == "fair" {
			f.deficit -= len(v.Data)
		}
		q.stats.Bytes -= len(v.Data)
		q.stats.Packets--
		if len(f.items) == 0 {
			q.active.Remove(f.turn)
			delete(q.flows, f.key)
		}
		if q.config.DelayMS > 0 && time.Since(v.Enqueued) > time.Duration(q.config.DelayMS)*time.Millisecond {
			q.stats.Expired++
			continue
		}
		return v, true
	}
	return Item{}, false
}
func (q *Queue) Next(ctx context.Context) (Item, error) {
	for {
		if err := ctx.Err(); err != nil {
			return Item{}, err
		}
		if b, ok := q.pop(); ok {
			return b, nil
		}
		select {
		case <-ctx.Done():
			return Item{}, ctx.Err()
		case <-q.done:
			return Item{}, errors.New("queue closed")
		case <-q.wake:
		}
	}
}
