package connectivity

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/shadowsocks/go-shadowsocks2/socks"
	ss "golang.getoutline.org/sdk/transport/shadowsocks"
	"golang.org/x/crypto/hkdf"
	"stunturn/internal/transport/mux"
	"stunturn/internal/transport/stream"
)

const shadowsocksProbeTarget = "omnilink-health.invalid:0"
const shadowsocksSaltLimit = 8192

// ShadowsocksSecret is ephemeral and never sent in signaling or persisted.
// Peer public keys and the execution digest come from authenticated signaling.
// Include both public keys and the execution context in the domain-separated KDF.
func ShadowsocksSecret(key *Key, remote, execution string) (string, error) {
	if key == nil || key.private == nil || execution == "" || len(execution) > 1024 || len(remote) != 64 {
		return "", errors.New("Shadowsocks identity and execution context required")
	}
	b, err := hex.DecodeString(remote)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid Shadowsocks peer key")
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return "", err
	}
	shared, err := key.private.ECDH(pub)
	if err != nil {
		return "", err
	}
	defer clear(shared)
	keys := []string{key.Public(), remote}
	slices.Sort(keys)
	info := "omnilink-shadowsocks-v1\x00" + execution + "\x00" + keys[0] + "\x00" + keys[1]
	secret := make([]byte, 32)
	defer clear(secret)
	if _, err = io.ReadFull(hkdf.New(sha256.New, shared, nil, []byte(info)), secret); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(secret), nil
}

// Never evict salts while a key remains live. Capacity exhaustion closes the
// session and requires fresh signaling/keys, rather than allowing old replays.
// Generated and received salts share a set, also fencing reflected ciphertext.
type shadowsocksSalts struct {
	mu        sync.Mutex
	seen      map[[32]byte]struct{}
	exhausted func()
}

func (s *shadowsocksSalts) claim(b []byte) error {
	if len(b) != 32 {
		return errors.New("invalid Shadowsocks salt")
	}
	var salt [32]byte
	copy(salt[:], b)
	s.mu.Lock()
	if _, ok := s.seen[salt]; ok {
		s.mu.Unlock()
		return errors.New("replayed Shadowsocks salt")
	}
	if len(s.seen) >= shadowsocksSaltLimit {
		s.mu.Unlock()
		if s.exhausted != nil {
			s.exhausted()
		}
		return errors.New("Shadowsocks session key rotation required")
	}
	if s.seen == nil {
		s.seen = make(map[[32]byte]struct{})
	}
	s.seen[salt] = struct{}{}
	s.mu.Unlock()
	return nil
}
func (s *shadowsocksSalts) GetSalt(b []byte) error {
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return s.claim(b)
}

type shadowsocksConn struct {
	net.Conn
	key           *ss.EncryptionKey
	salts         *shadowsocksSalts
	reader        io.Reader
	writer        *ss.Writer
	reads, writes sync.Mutex
}

func newShadowsocksConn(c net.Conn, key *ss.EncryptionKey, salts *shadowsocksSalts) *shadowsocksConn {
	w := ss.NewWriter(c, key)
	w.SetSaltGenerator(salts)
	return &shadowsocksConn{Conn: c, key: key, salts: salts, writer: w}
}
func (c *shadowsocksConn) Read(p []byte) (int, error) {
	c.reads.Lock()
	defer c.reads.Unlock()
	if c.reader == nil {
		var salt [32]byte
		if _, err := io.ReadFull(c.Conn, salt[:]); err != nil {
			return 0, err
		}
		if err := c.salts.claim(salt[:]); err != nil {
			return 0, err
		}
		c.reader = ss.NewReader(io.MultiReader(bytes.NewReader(salt[:]), c.Conn), c.key)
	}
	return c.reader.Read(p)
}
func (c *shadowsocksConn) Write(p []byte) (int, error) {
	c.writes.Lock()
	defer c.writes.Unlock()
	return c.writer.Write(p)
}
func (c *shadowsocksConn) Close() error {
	_ = c.Conn.SetDeadline(time.Now())
	return c.Conn.Close()
}
func (c *shadowsocksConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	// yamux Close sends FIN and permits the other half to drain.
	return c.Conn.Close()
}

func shadowsocksKey(secret string) (*ss.EncryptionKey, error) {
	b, err := base64.RawStdEncoding.DecodeString(secret)
	if err != nil || len(b) != 32 {
		return nil, errors.New("Shadowsocks requires a random session secret")
	}
	clear(b)
	return ss.NewEncryptionKey(ss.CHACHA20IETFPOLY1305, secret)
}

type ShadowsocksClient struct {
	session *yamux.Session
	key     *ss.EncryptionKey
	salts   *shadowsocksSalts
	stop    func() bool
	slots   chan struct{}
}

func NewShadowsocksClient(ctx context.Context, c net.Conn, secret string) (*ShadowsocksClient, error) {
	if c == nil {
		return nil, errors.New("Shadowsocks transport required")
	}
	key, err := shadowsocksKey(secret)
	if err != nil {
		return nil, err
	}
	session, err := yamux.Client(c, shadowsocksMuxConfig())
	if err != nil {
		return nil, err
	}
	out := &ShadowsocksClient{session: session, key: key, slots: make(chan struct{}, 32)}
	out.salts = &shadowsocksSalts{exhausted: func() { _ = c.Close() }}
	out.stop = context.AfterFunc(ctx, func() { session.Close() })
	return out, nil
}
func (c *ShadowsocksClient) Close() error { c.stop(); return c.session.Close() }
func (c *ShadowsocksClient) Wait() error  { <-c.session.CloseChan(); return net.ErrClosed }
func (c *ShadowsocksClient) Dial(ctx context.Context, address string) (net.Conn, error) {
	if address == shadowsocksProbeTarget {
		return nil, errors.New("reserved Shadowsocks control target")
	}
	return c.dial(ctx, address)
}
func (c *ShadowsocksClient) dial(ctx context.Context, address string) (net.Conn, error) {
	target := socks.ParseAddr(address)
	if target == nil {
		return nil, errors.New("invalid Shadowsocks target")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	select {
	case c.slots <- struct{}{}:
	default:
		return nil, errors.New("Shadowsocks stream limit")
	}
	release := func() { <-c.slots }
	raw, err := c.session.OpenStream()
	if err != nil {
		release()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()); raw.Close() })
	defer stop()
	deadline := time.Now().Add(8 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = raw.SetDeadline(deadline)
	conn := newShadowsocksConn(raw, c.key, c.salts)
	if _, err = conn.Write(target); err != nil {
		raw.Close()
		release()
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		raw.Close()
		release()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return &shadowsocksLease{Conn: conn, release: release}, nil
}
func (c *ShadowsocksClient) Probe(ctx context.Context) error {
	conn, err := c.dial(ctx, shadowsocksProbeTarget)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline := time.Now().Add(8 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	var request, reply [32]byte
	if _, err = rand.Read(request[:]); err != nil {
		return err
	}
	if _, err = conn.Write(request[:]); err != nil {
		return err
	}
	if _, err = io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(request[:], reply[:]) != 1 {
		return errors.New("Shadowsocks health response mismatch")
	}
	return nil
}

type shadowsocksLease struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *shadowsocksLease) Close() error {
	var err error
	c.once.Do(func() { err = c.Conn.Close(); c.release() })
	return err
}
func (c *shadowsocksLease) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}

func ServeShadowsocks(ctx context.Context, c net.Conn, secret string, o StreamServiceOptions) error {
	if o.Current == nil || o.Dial == nil {
		return errors.New("Shadowsocks authorization and target executor required")
	}
	if err := o.Current(); err != nil {
		return err
	}
	key, err := shadowsocksKey(secret)
	if err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	c = stream.Guard(run, c, o.Current, nil)
	defer c.Close()
	session, err := yamux.Server(c, shadowsocksMuxConfig())
	if err != nil {
		return err
	}
	salts := &shadowsocksSalts{exhausted: func() { _ = c.Close() }}
	var workers sync.WaitGroup
	defer func() { cancel(); session.Close(); workers.Wait() }()
	slots := make(chan struct{}, 32)
	var ready sync.Once
	for {
		raw, err := session.AcceptStream()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer raw.Close()
			conn := newShadowsocksConn(raw, key, salts)
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			target, err := socks.ReadAddr(conn)
			if err != nil || o.Current() != nil {
				return
			}
			if target.String() == shadowsocksProbeTarget {
				var nonce [32]byte
				if _, err = io.ReadFull(conn, nonce[:]); err != nil {
					return
				}
				if _, err = conn.Write(nonce[:]); err != nil {
					return
				}
				ready.Do(func() {
					if o.Ready != nil {
						o.Ready()
					}
				})
				return
			}
			out, err := o.Dial(run, target.String())
			if err != nil {
				return
			}
			defer out.Close()
			if o.Current() != nil {
				return
			}
			_ = conn.SetDeadline(time.Time{})
			ready.Do(func() {
				if o.Ready != nil {
					o.Ready()
				}
			})
			guarded := stream.Guard(run, conn, o.Current, nil)
			defer guarded.Close()
			stream.Bridge(run, guarded, out)
		}()
	}
}

func shadowsocksMuxConfig() *yamux.Config { c := mux.Config(); c.AcceptBacklog = 32; return c }
