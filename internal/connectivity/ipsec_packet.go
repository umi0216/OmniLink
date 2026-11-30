package connectivity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"stunturn/internal/model"
	"sync"
	"time"
)

// PacketIPsec delegates IKE and ESP to an isolated kernel executor. Application
// packets retain their original addresses; this is not a TCP/UDP proxy adapter.
type PacketIPsec struct {
	client        managedPacketEndpoint
	ctx           context.Context
	cancel        context.CancelFunc
	local, remote model.SourceSet
	mu            sync.Mutex
	pending       *packetProbe
	lastReply     time.Time
	packets       chan []byte
	done          chan struct{}
	err           error
}

// managedPacketEndpoint is supplied by the application. Connectivity does not
// import the platform manager or acquire privileges to construct its executor.
type managedPacketEndpoint interface {
	ReadPacket(context.Context) ([]byte, error)
	WritePacket(context.Context, []byte) error
	Close() error
}

func NewPacketIPsec(ctx context.Context, c managedPacketEndpoint, localPrefixes, remotePrefixes []string) (*PacketIPsec, error) {
	if c == nil {
		return nil, errors.New("IPsec managed packet executor required")
	}
	local, e := model.ParseSourceSet(localPrefixes)
	if e != nil {
		return nil, e
	}
	remote, e := model.ParseSourceSet(remotePrefixes)
	if e != nil {
		return nil, e
	}
	if local.Overlaps(remote) {
		return nil, errors.New("IPsec source ownership overlaps")
	}
	run, cancel := context.WithCancel(ctx)
	w := &PacketIPsec{client: c, ctx: run, cancel: cancel, local: local, remote: remote, packets: make(chan []byte, 64), done: make(chan struct{})}
	go w.receive()
	return w, nil
}
func (w *PacketIPsec) receive() {
	defer close(w.done)
	defer w.cancel()
	for {
		p, e := w.client.ReadPacket(w.ctx)
		if e != nil {
			w.err = e
			return
		}
		src, dst, ok := packetAddresses(p)
		if !ok || !w.remote.Allows(src) || !w.local.Allows(dst) {
			continue
		}
		if w.control(p, src, dst) {
			continue
		}
		select {
		case w.packets <- p:
		case <-w.ctx.Done():
			return
		default:
		}
	}
}
func (w *PacketIPsec) ReadPacket() ([]byte, error) {
	select {
	case <-w.done:
		if w.err != nil {
			return nil, w.err
		}
		return nil, w.ctx.Err()
	case p := <-w.packets:
		return p, nil
	}
}
func (w *PacketIPsec) WritePacket(p []byte) error {
	s, d, ok := packetAddresses(p)
	if !ok {
		return errors.New("invalid IPsec IP packet")
	}
	if !w.local.Allows(s) || !w.remote.Allows(d) {
		return errors.New("IPsec address outside authority")
	}
	return w.client.WritePacket(w.ctx, p)
}
func (w *PacketIPsec) Close() error { w.cancel(); w.client.Close(); <-w.done; return nil }

func ipsecProbe(src, dst netip.Addr, kind byte, nonce [16]byte) []byte {
	p := makePacketProbe(src, dst, kind, nonce)
	if src.Is6() {
		p[7] = 64
		return p
	}
	p[8] = 64
	p[10] = 0
	p[11] = 0
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return p
}
func (w *PacketIPsec) control(p []byte, src, dst netip.Addr) bool {
	h, proto := 20, p[9]
	if src.Is6() {
		h, proto = 40, p[6]
	}
	if proto != 253 {
		return false
	}
	// The profile reserves all protocol-253 traffic. Malformed control packets
	// cannot escape into the host or bypass the business NativeGuard.
	if len(p) != packetTransportMTU || !bytes.Equal(p[h:h+len(packetProbeMagic)], []byte(packetProbeMagic)) {
		return true
	}
	kind := p[h+len(packetProbeMagic)]
	nonce := [16]byte(p[h+len(packetProbeMagic)+1 : h+len(packetProbeMagic)+17])
	w.mu.Lock()
	defer w.mu.Unlock()
	if kind == 1 && time.Since(w.lastReply) >= time.Second {
		w.lastReply = time.Now()
		_ = w.client.WritePacket(w.ctx, ipsecProbe(dst, src, 2, nonce))
	}
	if kind == 2 && w.pending != nil && time.Now().Before(w.pending.until) && nonce == w.pending.nonce {
		select {
		case w.pending.reply <- struct{}{}:
		default:
		}
	}
	return true
}
func (w *PacketIPsec) Probe(parent context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	var src, dst netip.Addr
	for _, s := range w.local.Prefixes() {
		for _, d := range w.remote.Prefixes() {
			a, b := netip.MustParsePrefix(s).Addr(), netip.MustParsePrefix(d).Addr()
			if a.Is6() == b.Is6() {
				src, dst = a, b
				break
			}
		}
		if src.IsValid() {
			break
		}
	}
	if !src.IsValid() {
		return 0, errors.New("IPsec probe address family unavailable")
	}
	p := &packetProbe{reply: make(chan struct{}, 1)}
	p.until, _ = ctx.Deadline()
	if _, e := rand.Read(p.nonce[:]); e != nil {
		return 0, e
	}
	w.mu.Lock()
	if w.pending != nil {
		w.mu.Unlock()
		return 0, errors.New("IPsec probe already active")
	}
	w.pending = p
	w.mu.Unlock()
	defer func() { w.mu.Lock(); w.pending = nil; w.mu.Unlock() }()
	data := ipsecProbe(src, dst, 1, p.nonce)
	start := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if e := w.client.WritePacket(ctx, data); e != nil {
			return 0, e
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-w.done:
			if w.err != nil {
				return 0, w.err
			}
			return 0, w.ctx.Err()
		case <-p.reply:
			return time.Since(start), nil
		case <-tick.C:
		}
	}
}
