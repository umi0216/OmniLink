package mtu

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const header = 16
const tag = 16
const assemblies = 32
const replayWindow = 256

type Status struct {
	PayloadMTU  int    `json:"payload_mtu"`
	RecordLimit int    `json:"record_limit"`
	Confirmed   bool   `json:"confirmed"`
	Recoveries  uint64 `json:"recoveries"`
	Sent        uint64 `json:"fragments_sent"`
	Dropped     uint64 `json:"dropped"`
}
type write struct {
	data   []byte
	result chan error
}
type probe struct {
	id    uint64
	size  int
	nonce [16]byte
	until time.Time
}
type Carrier struct {
	raw                 io.ReadWriteCloser
	sendKey, receiveKey [32]byte
	authorize           func() error
	run                 context.Context
	cancel              context.CancelFunc
	closeOnce           sync.Once
	wg                  sync.WaitGroup
	writes              chan write
	incoming            chan []byte
	sequence            atomic.Uint64
	sent, dropped       atomic.Uint64
	control             sync.Mutex
	discovery           discovery
	pending             *probe
	lastReply           time.Time
}

// New takes ownership of raw. Keys must be independent directional keys derived
// from authenticated session material; an anonymous or self-selected peer key
// must never reach this constructor. authorize is rechecked at each raw send.
func New(parent context.Context, raw io.ReadWriteCloser, sendKey, receiveKey [32]byte, authorize func() error) (*Carrier, error) {
	if parent == nil || raw == nil || sendKey == ([32]byte{}) || receiveKey == ([32]byte{}) || sendKey == receiveKey || authorize == nil {
		return nil, errors.New("authenticated directional MTU context required")
	}
	run, cancel := context.WithCancel(parent)
	c := &Carrier{raw: raw, sendKey: sendKey, receiveKey: receiveKey, authorize: authorize, run: run, cancel: cancel, writes: make(chan write, 8), incoming: make(chan []byte, 64), discovery: newDiscovery()}
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		cancel()
		return nil, err
	}
	c.sequence.Store(uint64(binary.BigEndian.Uint32(seed[:])))
	c.wg.Add(4)
	go c.reader()
	go c.writer()
	go c.prober()
	go func() { defer c.wg.Done(); <-run.Done(); c.closeRaw() }()
	return c, nil
}
func (c *Carrier) closeRaw()    { c.closeOnce.Do(func() { c.raw.Close() }) }
func (c *Carrier) fail()        { c.cancel(); c.closeRaw() }
func (c *Carrier) Close() error { c.fail(); c.wg.Wait(); return nil }
func (c *Carrier) Snapshot() Status {
	c.control.Lock()
	defer c.control.Unlock()
	return Status{PayloadMTU: c.discovery.current, RecordLimit: MaximumRecord, Confirmed: c.discovery.healthy, Recoveries: c.discovery.recoveries, Sent: c.sent.Load(), Dropped: c.dropped.Load()}
}
func (c *Carrier) Read(b []byte) (int, error) {
	select {
	case <-c.run.Done():
		return 0, net.ErrClosed
	default:
	}
	select {
	case <-c.run.Done():
		return 0, net.ErrClosed
	case p := <-c.incoming:
		if len(b) < len(p) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, p), nil
	}
}
func (c *Carrier) next() (uint64, error) {
	id := c.sequence.Add(1)
	if id == 0 {
		c.fail()
		return 0, errors.New("MTU sequence exhausted")
	}
	return id, nil
}
func (c *Carrier) Write(p []byte) (int, error) {
	if len(p) == 0 || len(p) > MaximumRecord {
		return 0, errors.New("MTU record exceeds contract")
	}
	id, err := c.next()
	if err != nil {
		return 0, err
	}
	c.control.Lock()
	chunk := c.discovery.current - overhead
	c.control.Unlock()
	count := (len(p) + chunk - 1) / chunk
	for i := 0; i < count; i++ {
		part := p[i*chunk : min(len(p), (i+1)*chunk)]
		b := make([]byte, overhead+len(part))
		b[0] = 1
		b[2] = byte(i)
		b[3] = byte(count)
		binary.BigEndian.PutUint64(b[4:12], id)
		binary.BigEndian.PutUint16(b[12:14], uint16(len(p)))
		binary.BigEndian.PutUint16(b[14:16], uint16(chunk))
		copy(b[header:], part)
		c.sign(b)
		if err = c.send(b); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
func (c *Carrier) sign(b []byte) {
	h := hmac.New(sha256.New, c.sendKey[:])
	h.Write(b[:len(b)-tag])
	copy(b[len(b)-tag:], h.Sum(nil)[:tag])
}
func (c *Carrier) authenticated(b []byte) bool {
	if len(b) < overhead || len(b) > Ceiling || b[0] != 1 {
		return false
	}
	h := hmac.New(sha256.New, c.receiveKey[:])
	h.Write(b[:len(b)-tag])
	return hmac.Equal(b[len(b)-tag:], h.Sum(nil)[:tag])
}
func (c *Carrier) send(b []byte) error {
	response := make(chan error, 1)
	select {
	case <-c.run.Done():
		return net.ErrClosed
	case c.writes <- write{b, response}:
	}
	select {
	case <-c.run.Done():
		return net.ErrClosed
	case err := <-response:
		return err
	}
}
func (c *Carrier) writer() {
	defer c.wg.Done()
	defer c.fail()
	for {
		select {
		case <-c.run.Done():
			return
		case w := <-c.writes:
			if c.run.Err() != nil {
				return
			}
			err := c.authorize()
			if err == nil {
				var n int
				n, err = c.raw.Write(w.data)
				if err == nil && n != len(w.data) {
					err = io.ErrShortWrite
				}
			}
			w.result <- err
			if err != nil {
				if errors.Is(err, syscall.EMSGSIZE) {
					c.control.Lock()
					if w.data[1] == 1 && c.pending != nil && c.pending.id == binary.BigEndian.Uint64(w.data[4:12]) {
						c.discovery.result(len(w.data), false, time.Now())
						c.pending = nil
					} else if w.data[1] == 0 && len(w.data) > Base {
						c.discovery.current = Base
						c.discovery.healthy = false
						c.discovery.misses = 0
						c.discovery.recoveries++
					}
					c.control.Unlock()
					c.dropped.Add(1)
					continue
				}
				return
			}
			c.sent.Add(1)
		}
	}
}

type assembly struct {
	total, chunk, count int
	pieces              [5][]byte
	until               time.Time
}

func (c *Carrier) reader() {
	defer c.wg.Done()
	defer c.fail()
	pending := map[uint64]*assembly{}
	seen := map[uint64]bool{}
	var latest uint64
	buf := make([]byte, Ceiling+1)
	for {
		n, err := c.raw.Read(buf)
		if err != nil {
			return
		}
		b := buf[:n]
		if !c.authenticated(b) {
			c.dropped.Add(1)
			continue
		}
		id := binary.BigEndian.Uint64(b[4:12])
		if id == 0 {
			c.dropped.Add(1)
			continue
		}
		if b[1] == 1 || b[1] == 2 {
			c.controlFrame(b, id)
			continue
		}
		if b[1] != 0 {
			c.dropped.Add(1)
			continue
		}
		total, chunk := int(binary.BigEndian.Uint16(b[12:14])), int(binary.BigEndian.Uint16(b[14:16]))
		index, count := int(b[2]), int(b[3])
		if total < 1 || total > MaximumRecord || chunk < Base-overhead || chunk > Ceiling-overhead || count != (total+chunk-1)/chunk || index >= count || len(b) != overhead+min(chunk, total-index*chunk) {
			c.dropped.Add(1)
			continue
		}
		now := time.Now()
		if latest >= id && latest-id >= replayWindow || seen[id] {
			c.dropped.Add(1)
			continue
		}
		if id > latest {
			latest = id
		}
		for old := range seen {
			if latest >= old && latest-old >= replayWindow {
				delete(seen, old)
			}
		}
		for old, a := range pending {
			if !now.Before(a.until) || latest >= old && latest-old >= replayWindow {
				delete(pending, old)
				if latest >= old && latest-old < replayWindow {
					seen[old] = true
				}
				c.dropped.Add(1)
			}
		}
		if seen[id] {
			c.dropped.Add(1)
			continue
		}
		a := pending[id]
		if a == nil {
			if len(pending) >= assemblies {
				c.dropped.Add(1)
				continue
			}
			a = &assembly{total: total, chunk: chunk, count: count, until: now.Add(2 * time.Second)}
			pending[id] = a
		}
		if a.total != total || a.chunk != chunk || a.count != count {
			delete(pending, id)
			seen[id] = true
			c.dropped.Add(1)
			continue
		}
		body := b[header : len(b)-tag]
		if a.pieces[index] != nil {
			if !bytes.Equal(a.pieces[index], body) {
				delete(pending, id)
				seen[id] = true
			}
			c.dropped.Add(1)
			continue
		}
		a.pieces[index] = bytes.Clone(body)
		complete := true
		for i := 0; i < count; i++ {
			complete = complete && a.pieces[i] != nil
		}
		if !complete {
			continue
		}
		packet := make([]byte, 0, total)
		for i := 0; i < count; i++ {
			packet = append(packet, a.pieces[i]...)
		}
		delete(pending, id)
		seen[id] = true
		select {
		case <-c.run.Done():
			return
		case c.incoming <- packet:
		default:
			c.dropped.Add(1)
		}
	}
}
func (c *Carrier) controlFrame(b []byte, id uint64) {
	if len(b) < Base || b[2] != 0 || b[3] != 0 || int(binary.BigEndian.Uint16(b[12:14])) != len(b) || binary.BigEndian.Uint16(b[14:16]) != 0 {
		c.dropped.Add(1)
		return
	}
	now := time.Now()
	c.control.Lock()
	if b[1] == 2 {
		p := c.pending
		if p != nil && p.id == id && p.size == len(b) && now.Before(p.until) && bytes.Equal(p.nonce[:], b[header:header+16]) {
			c.discovery.result(p.size, true, now)
			c.pending = nil
		}
		c.control.Unlock()
		return
	}
	if now.Sub(c.lastReply) < 250*time.Millisecond {
		c.control.Unlock()
		return
	}
	c.lastReply = now
	c.control.Unlock()
	reply := bytes.Clone(b)
	reply[1] = 2
	c.sign(reply)
	// Never block the receive loop on a congested writer. Probe loss is retried;
	// there is no per-packet goroutine and no unbounded control queue.
	select {
	case c.writes <- write{reply, make(chan error, 1)}:
	default:
		c.dropped.Add(1)
	}
}
func (c *Carrier) prober() {
	defer c.wg.Done()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-c.run.Done():
			return
		case now := <-tick.C:
			c.control.Lock()
			if c.pending != nil {
				if now.Before(c.pending.until) {
					c.control.Unlock()
					continue
				}
				c.discovery.result(c.pending.size, false, now)
				c.pending = nil
			}
			size := c.discovery.target(now)
			id, err := c.next()
			if err != nil {
				c.control.Unlock()
				return
			}
			p := &probe{id: id, size: size, until: now.Add(probeTimeout)}
			if _, err = rand.Read(p.nonce[:]); err != nil {
				c.control.Unlock()
				c.fail()
				return
			}
			c.pending = p
			c.control.Unlock()
			b := make([]byte, size)
			b[0], b[1] = 1, 1
			binary.BigEndian.PutUint64(b[4:12], id)
			binary.BigEndian.PutUint16(b[12:14], uint16(size))
			copy(b[header:], p.nonce[:])
			c.sign(b)
			select {
			case c.writes <- write{b, make(chan error, 1)}:
			default:
				c.dropped.Add(1)
			}
		}
	}
}
