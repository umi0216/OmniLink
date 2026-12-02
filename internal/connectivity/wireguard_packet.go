package connectivity

import (
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"stunturn/internal/model"
	"stunturn/internal/transport/mtu"
)

// PacketWireGuard carries original IP packets without a userspace TCP stack or
// stream framing. It owns no OS interface, route, firewall, DNS or address pool.
// Its immutable address sets come from authority; the business executor must
// additionally enforce the current Grant and per-flow policy on every packet.
// The session handler must admit the full-size path before attaching this
// endpoint, and keep authorization and path health checks active afterwards.
type PacketWireGuard struct {
	adaptive  *mtu.Carrier
	device    *device.Device
	packets   *packetTUN
	once      sync.Once
	initiator bool
}

const packetWireGuardMTU = packetTransportMTU

type packetTUN struct {
	local, remote     model.SourceSet
	outbound, inbound chan []byte
	control           chan []byte
	controlMu         sync.Mutex
	pending           *packetProbe
	lastProbeReply    time.Time
	done              chan struct{}
	events            chan tun.Event
	once              sync.Once
}

func newPacketTUN(local, remote model.SourceSet) *packetTUN {
	t := &packetTUN{local: local, remote: remote, outbound: make(chan []byte, 64), control: make(chan []byte, 4), inbound: make(chan []byte, 64), done: make(chan struct{}), events: make(chan tun.Event, 1)}
	t.events <- tun.EventUp
	return t
}
func (t *packetTUN) File() *os.File           { return nil }
func (t *packetTUN) Name() (string, error)    { return "omnilink-packet", nil }
func (t *packetTUN) MTU() (int, error)        { return packetWireGuardMTU, nil }
func (t *packetTUN) BatchSize() int           { return 1 }
func (t *packetTUN) Events() <-chan tun.Event { return t.events }
func (t *packetTUN) Close() error             { t.once.Do(func() { close(t.done); close(t.events) }); return nil }
func (t *packetTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.done:
		return 0, os.ErrClosed
	default:
	}
	select {
	case <-t.done:
		return 0, os.ErrClosed
	case p := <-t.control:
		if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset > len(bufs[0]) || len(p) > len(bufs[0])-offset {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case p := <-t.outbound:
		if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset > len(bufs[0]) || len(p) > len(bufs[0])-offset {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	}
}
func (t *packetTUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		if offset < 0 || offset > len(b) {
			return i, io.ErrShortBuffer
		}
		p := b[offset:]
		src, dst, ok := packetAddresses(p)
		// WireGuard also validates peer AllowedIPs. Recheck both directions of the
		// immutable address contract before making any decrypted data observable.
		if !ok || !t.remote.Allows(src) || !t.local.Allows(dst) {
			continue
		}
		if t.handleProbe(p, src, dst) {
			continue
		}
		select {
		case <-t.done:
			return i, os.ErrClosed
		default:
		}
		select {
		case <-t.done:
			return i, os.ErrClosed
		case t.inbound <- append([]byte(nil), p...):
		}
	}
	return len(bufs), nil
}

// The caller owns c until argument validation succeeds. Afterwards Close owns
// both the encrypted datagram carrier and bounded packet queues.
type PacketWireGuardOptions struct {
	Context   context.Context
	Session   string
	Authorize func() error
}

func NewPacketWireGuard(c io.ReadWriteCloser, key *Key, remoteKey string, localPrefixes, remotePrefixes []string, adaptive ...PacketWireGuardOptions) (*PacketWireGuard, error) {
	if len(adaptive) > 1 {
		return nil, errors.New("one MTU contract required")
	}
	if c == nil || key == nil || key.private == nil {
		return nil, errors.New("packet WireGuard requires transport and identity")
	}
	local, err := model.ParseSourceSet(localPrefixes)
	if err != nil {
		return nil, err
	}
	remoteSet, err := model.ParseSourceSet(remotePrefixes)
	if err != nil {
		return nil, err
	}
	if local.Overlaps(remoteSet) {
		return nil, errors.New("packet WireGuard address ownership overlaps")
	}
	pub, err := hex.DecodeString(remoteKey)
	if err != nil || len(pub) != 32 {
		return nil, errors.New("invalid packet WireGuard peer key")
	}
	remote, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	remoteKey = hex.EncodeToString(pub)
	shared, err := key.private.ECDH(remote)
	if err != nil {
		return nil, errors.New("invalid packet WireGuard peer key")
	}
	defer clear(shared)
	var adapted *mtu.Carrier
	if len(adaptive) == 1 {
		o := adaptive[0]
		if o.Session == "" || len(o.Session) > 256 || o.Context == nil || o.Authorize == nil {
			return nil, errors.New("MTU requires the authenticated session plan")
		}
		derive := func(sender, receiver string) ([32]byte, error) {
			b, e := hkdf.Key(sha256.New, shared, []byte("omnilink-auth-mtu-v1"), o.Session+"\x00"+sender+receiver, 32)
			var out [32]byte
			copy(out[:], b)
			return out, e
		}
		send, e := derive(key.Public(), remoteKey)
		if e != nil {
			return nil, e
		}
		receive, e := derive(remoteKey, key.Public())
		if e != nil {
			return nil, e
		}
		adapted, err = mtu.New(o.Context, c, send, receive, o.Authorize)
		if err != nil {
			return nil, err
		}
		c = adapted
	}
	t := newPacketTUN(local, remoteSet)
	d := device.NewDevice(t, &datagramBind{conn: c}, device.NewLogger(device.LogLevelSilent, ""))
	w := &PacketWireGuard{adaptive: adapted, device: d, packets: t, initiator: key.Public() < remoteKey}
	// One deterministic startup initiator avoids simultaneous keepalive/probe
	// handshakes. Peer identity is already pinned by authenticated signaling.
	keepalive := 0
	if w.initiator {
		keepalive = 15
	}
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:1\npersistent_keepalive_interval=%d\n", hex.EncodeToString(key.private.Bytes()), remoteKey, keepalive)
	for _, p := range remoteSet.Prefixes() {
		cfg += "allowed_ip=" + p + "\n"
	}
	if err = d.IpcSet(cfg); err == nil {
		err = d.Up()
	}
	if err != nil {
		w.Close()
		return nil, errors.New("packet WireGuard configuration failed")
	}
	return w, nil
}
func (w *PacketWireGuard) ReadPacket() ([]byte, error) {
	select {
	case <-w.packets.done:
		return nil, os.ErrClosed
	default:
	}
	select {
	case <-w.packets.done:
		return nil, os.ErrClosed
	case p := <-w.packets.inbound:
		return p, nil
	}
}
func (w *PacketWireGuard) WritePacket(p []byte) error {
	src, dst, ok := packetAddresses(p)
	if !ok || !w.packets.local.Allows(src) || !w.packets.remote.Allows(dst) {
		return errors.New("packet outside WireGuard address contract")
	}
	select {
	case <-w.packets.done:
		return os.ErrClosed
	default:
	}
	select {
	case <-w.packets.done:
		return os.ErrClosed
	case w.packets.outbound <- append([]byte(nil), p...):
		return nil
	}
}
func (w *PacketWireGuard) Close() error { w.once.Do(func() { w.device.Close() }); return nil }

func (w *PacketWireGuard) AdaptiveMTU() *mtu.Status {
	if w.adaptive == nil {
		return nil
	}
	s := w.adaptive.Snapshot()
	return &s
}

// LastHandshake exposes only a timestamp; UAPI secret fields never escape the
// driver or enter a log/status response. A handshake alone does not prove MTU.
func (w *PacketWireGuard) LastHandshake() (time.Time, error) {
	raw, err := w.device.IpcGet()
	if err != nil {
		return time.Time{}, errors.New("packet WireGuard state unavailable")
	}
	var sec, nsec int64
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if key != "last_handshake_time_sec" && key != "last_handshake_time_nsec" {
			continue
		}
		n, e := strconv.ParseInt(value, 10, 64)
		if e != nil || n < 0 {
			return time.Time{}, errors.New("invalid handshake timestamp")
		}
		if key == "last_handshake_time_sec" {
			sec = n
		} else {
			nsec = n
		}
	}
	if sec == 0 {
		return time.Time{}, nil
	}
	return time.Unix(sec, nsec), nil
}
func (w *PacketWireGuard) WaitHandshake(ctx context.Context) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		at, err := w.LastHandshake()
		if err != nil {
			return err
		}
		if !at.IsZero() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.packets.done:
			return os.ErrClosed
		case <-tick.C:
		}
	}
}
