package connectivity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
	"stunturn/internal/model"
)

const quicPacketMTU = packetTransportMTU
const quicFragmentSize = 1000
const quicFragmentHeader = 14
const quicReassemblyLimit = 32

type quicFragments struct {
	kind   byte
	total  int
	pieces [2][]byte
	until  time.Time
}
type quicProbe struct {
	payload []byte
	reply   chan struct{}
}

// PacketQUIC carries original IP packets in QUIC DATAGRAM frames. Bounded
// transport fragments preserve the 1280-byte IP MTU over 1200-byte QUIC paths;
// they neither retransmit lost packets nor turn IP traffic into TCP streams.
type PacketQUIC struct {
	connection    *quic.Conn
	transport     *quic.Transport
	carrier       *connectedPacketCarrier
	local, remote model.SourceSet
	run           context.Context
	cancel        context.CancelFunc
	parentMu      sync.Mutex
	stopParent    func() bool
	once          sync.Once
	readerDone    chan struct{}
	incoming      chan []byte
	writes        sync.Mutex
	sequence      uint64
	control       sync.Mutex
	pending       *quicProbe
	lastReply     time.Time
	dropped       atomic.Uint64
}

// NewPacketQUIC owns raw after argument validation succeeds. Close joins all
// carrier and receiver workers; failures after ownership close raw as well.
func NewPacketQUIC(parent context.Context, raw io.ReadWriteCloser, key *QUICKey, remoteKey string, provider bool, localPrefixes, remotePrefixes []string) (*PacketQUIC, error) {
	if raw == nil {
		return nil, errors.New("QUIC packet carrier required")
	}
	local, err := model.ParseSourceSet(localPrefixes)
	if err != nil {
		return nil, err
	}
	remote, err := model.ParseSourceSet(remotePrefixes)
	if err != nil {
		return nil, err
	}
	if local.Overlaps(remote) {
		return nil, errors.New("QUIC packet address ownership overlaps")
	}
	tlsConfig, err := key.tlsConfig(remoteKey, provider)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(parent)
	carrier := newPacketCarrier(raw)
	transport := &quic.Transport{Conn: carrier, ConnectionIDLength: 8}
	fail := func() { cancel(); carrier.Close(); transport.Close() }
	config := &quic.Config{EnableDatagrams: true, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1, HandshakeIdleTimeout: 8 * time.Second, MaxIdleTimeout: 20 * time.Second, KeepAlivePeriod: 5 * time.Second, InitialPacketSize: 1200, DisablePathMTUDiscovery: true, Allow0RTT: false}
	setup, stop := context.WithTimeout(run, 12*time.Second)
	defer stop()
	var connection *quic.Conn
	if provider {
		listener, e := transport.Listen(tlsConfig, config)
		if e != nil {
			fail()
			return nil, e
		}
		connection, err = listener.Accept(setup)
		_ = listener.Close() // accepted connection remains; reject any extra sessions
	} else {
		connection, err = transport.Dial(setup, carrierPeer, tlsConfig, config)
	}
	if err != nil {
		fail()
		return nil, err
	}
	state := connection.ConnectionState()
	if !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote || state.Used0RTT {
		connection.CloseWithError(1, "packet capabilities required")
		fail()
		return nil, errors.New("peer lacks authenticated QUIC datagrams")
	}
	w := &PacketQUIC{connection: connection, transport: transport, carrier: carrier, local: local, remote: remote, run: run, cancel: cancel, readerDone: make(chan struct{}), incoming: make(chan []byte, 64)}
	go w.receive()
	w.parentMu.Lock()
	w.stopParent = context.AfterFunc(parent, func() { w.Close() })
	w.parentMu.Unlock()
	return w, nil
}
func (w *PacketQUIC) Close() error {
	w.once.Do(func() {
		w.parentMu.Lock()
		if w.stopParent != nil {
			w.stopParent()
		}
		w.parentMu.Unlock()
		w.cancel()
		// Closing the owned carrier first also unblocks a stalled write or QUIC read.
		_ = w.carrier.Close()
		_ = w.connection.CloseWithError(0, "closed")
		_ = w.transport.Close()
	})
	<-w.readerDone
	return nil
}
func (w *PacketQUIC) ReadPacket() ([]byte, error) {
	if w.run.Err() != nil {
		return nil, net.ErrClosed
	}
	select {
	case <-w.run.Done():
		return nil, net.ErrClosed
	case p := <-w.incoming:
		return p, nil
	}
}
func (w *PacketQUIC) WritePacket(p []byte) error {
	src, dst, ok := packetAddresses(p)
	if !ok || !w.local.Allows(src) || !w.remote.Allows(dst) {
		return errors.New("packet outside QUIC address contract")
	}
	return w.send(0, p)
}
func (w *PacketQUIC) send(kind byte, p []byte) error {
	w.writes.Lock()
	defer w.writes.Unlock()
	if w.run.Err() != nil {
		return net.ErrClosed
	}
	if len(p) == 0 || len(p) > quicPacketMTU || w.sequence == ^uint64(0) {
		return errors.New("QUIC packet size or sequence exhausted")
	}
	w.sequence++
	count := (len(p) + quicFragmentSize - 1) / quicFragmentSize
	for i := 0; i < count; i++ {
		end := min(len(p), (i+1)*quicFragmentSize)
		frame := make([]byte, quicFragmentHeader+end-i*quicFragmentSize)
		frame[0] = 1
		frame[1] = kind
		binary.BigEndian.PutUint64(frame[2:10], w.sequence)
		binary.BigEndian.PutUint16(frame[10:12], uint16(len(p)))
		frame[12] = byte(i)
		frame[13] = byte(count)
		copy(frame[14:], p[i*quicFragmentSize:end])
		if err := w.connection.SendDatagram(frame); err != nil {
			return err
		}
	}
	return nil
}
func (w *PacketQUIC) receive() {
	defer close(w.readerDone)
	defer w.cancel()
	fragments := make(map[uint64]*quicFragments)
	seen := make(map[uint64]struct{})
	var latest uint64
	for {
		frame, err := w.connection.ReceiveDatagram(w.run)
		if err != nil {
			return
		}
		now := time.Now()
		for id, assembly := range fragments {
			if now.After(assembly.until) || latest >= id && latest-id >= 256 {
				delete(fragments, id)
				w.dropped.Add(1)
			}
		}
		if len(frame) < quicFragmentHeader || frame[0] != 1 || frame[1] > 2 {
			w.dropped.Add(1)
			continue
		}
		id := binary.BigEndian.Uint64(frame[2:10])
		total := int(binary.BigEndian.Uint16(frame[10:12]))
		index, count := int(frame[12]), int(frame[13])
		kind := frame[1]
		if id == 0 || total < 20 || total > quicPacketMTU || count != (total+quicFragmentSize-1)/quicFragmentSize || index >= count || len(frame) != quicFragmentHeader+min(quicFragmentSize, total-index*quicFragmentSize) || kind != 0 && total != quicPacketMTU {
			w.dropped.Add(1)
			continue
		}
		if latest >= id && latest-id >= 256 {
			w.dropped.Add(1)
			continue
		}
		if _, ok := seen[id]; ok {
			w.dropped.Add(1)
			continue
		}
		if id > latest {
			latest = id
			for old := range seen {
				if latest-old >= 256 {
					delete(seen, old)
				}
			}
		}
		assembly := fragments[id]
		if assembly == nil {
			if len(fragments) >= quicReassemblyLimit {
				w.dropped.Add(1)
				continue
			}
			assembly = &quicFragments{kind: kind, total: total, until: now.Add(2 * time.Second)}
			fragments[id] = assembly
		}
		if assembly.kind != kind || assembly.total != total {
			delete(fragments, id)
			seen[id] = struct{}{}
			w.dropped.Add(1)
			continue
		}
		if assembly.pieces[index] != nil {
			if !bytes.Equal(assembly.pieces[index], frame[14:]) {
				delete(fragments, id)
				seen[id] = struct{}{}
				w.dropped.Add(1)
			}
			continue
		}
		assembly.pieces[index] = bytes.Clone(frame[14:])
		if assembly.pieces[0] == nil || count == 2 && assembly.pieces[1] == nil {
			continue
		}
		p := append(assembly.pieces[0], assembly.pieces[1]...)
		delete(fragments, id)
		seen[id] = struct{}{}
		if kind != 0 {
			w.handleControl(kind, p)
			continue
		}
		src, dst, ok := packetAddresses(p)
		if !ok || !w.remote.Allows(src) || !w.local.Allows(dst) {
			w.dropped.Add(1)
			continue
		}
		select {
		case <-w.run.Done():
			return
		case w.incoming <- p:
		default:
			w.dropped.Add(1)
		}
	}
}
func (w *PacketQUIC) handleControl(kind byte, p []byte) {
	w.control.Lock()
	if kind == 2 {
		if w.pending != nil && bytes.Equal(w.pending.payload, p) {
			select {
			case w.pending.reply <- struct{}{}:
			default:
			}
		}
		w.control.Unlock()
		return
	}
	if time.Since(w.lastReply) < time.Second {
		w.control.Unlock()
		return
	}
	w.lastReply = time.Now()
	w.control.Unlock()
	_ = w.send(2, p)
}
func (w *PacketQUIC) Probe(parent context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	probe := &quicProbe{payload: make([]byte, quicPacketMTU), reply: make(chan struct{}, 1)}
	if _, err := rand.Read(probe.payload); err != nil {
		return 0, err
	}
	w.control.Lock()
	if w.pending != nil {
		w.control.Unlock()
		return 0, errors.New("QUIC packet probe already active")
	}
	w.pending = probe
	w.control.Unlock()
	defer func() {
		w.control.Lock()
		if w.pending == probe {
			w.pending = nil
		}
		w.control.Unlock()
	}()
	// SendDatagram can wait for congestion-control queue space. A failed health
	// deadline retires this path and unblocks that queue; no abandoned send task.
	stop := context.AfterFunc(ctx, func() { w.Close() })
	defer stop()
	start := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := w.send(1, probe.payload); err != nil {
			return 0, err
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-w.run.Done():
			return 0, os.ErrClosed
		case <-probe.reply:
			return time.Since(start), nil
		case <-tick.C:
		}
	}
}
func (w *PacketQUIC) Traffic() (sent, received, dropped uint64) {
	return w.carrier.sent.Load(), w.carrier.received.Load(), w.carrier.dropped.Load() + w.dropped.Load()
}
