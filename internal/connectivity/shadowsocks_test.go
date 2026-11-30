package connectivity

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/shadowsocks/go-shadowsocks2/core"
	"github.com/shadowsocks/go-shadowsocks2/socks"
	"stunturn/internal/transport/mux"
	"stunturn/internal/transport/stream"
)

func TestShadowsocksSessionKeysBindPeersAndExecution(t *testing.T) {
	a, _ := NewKey()
	b, _ := NewKey()
	x, e := ShadowsocksSecret(a, b.Public(), "grant1")
	if e != nil {
		t.Fatal(e)
	}
	y, e := ShadowsocksSecret(b, a.Public(), "grant1")
	if e != nil || x != y {
		t.Fatal("key disagreement", e)
	}
	z, _ := ShadowsocksSecret(a, b.Public(), "grant2")
	if z == x {
		t.Fatal("execution context ignored")
	}
	if _, e = ShadowsocksSecret(a, "0000000000000000000000000000000000000000000000000000000000000000", "grant1"); e == nil {
		t.Fatal("low order key accepted")
	}
}
func TestShadowsocksPolicyReplayRevocationAndInterop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, b := sshTestTCP(t)
	secret := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	var revoked atomic.Bool
	var calls atomic.Int64
	current := func() error {
		if revoked.Load() {
			return errors.New("revoked")
		}
		return nil
	}
	done := make(chan error, 1)
	go func() {
		done <- ServeShadowsocks(ctx, b, secret, StreamServiceOptions{Current: current, Dial: func(ctx context.Context, target string) (net.Conn, error) {
			calls.Add(1)
			if target != "service.example:443" {
				return nil, errors.New("denied")
			}
			l, r := net.Pipe()
			go func() { defer r.Close(); io.Copy(r, r) }()
			return stream.Guard(ctx, l, current, nil), nil
		}})
	}()
	client, e := NewShadowsocksClient(ctx, a, secret)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if e = client.Probe(ctx); e != nil {
		t.Fatal("authenticated probe", e)
	}
	conn, e := client.Dial(ctx, "service.example:443")
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	payload := bytes.Repeat([]byte("large encrypted echo"), 2048)
	wrote := make(chan error, 1)
	go func() { _, e := conn.Write(payload); wrote <- e }()
	got := make([]byte, len(payload))
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, e = io.ReadFull(conn, got); e != nil || !bytes.Equal(got, payload) {
		t.Fatal("encrypted body", e)
	}
	if e = <-wrote; e != nil {
		t.Fatal(e)
	}
	_ = conn.SetDeadline(time.Time{})
	denied, e := client.Dial(ctx, "forbidden.example:443")
	if e != nil {
		t.Fatal(e)
	}
	_ = denied.SetDeadline(time.Now().Add(time.Second))
	_, e = denied.Read(make([]byte, 1))
	denied.Close()
	if e == nil {
		t.Fatal("denied target returned data")
	}
	// Separate Shadowsocks implementation on the same stream framing: no OmniLink
	// cipher implementation or custom destination header on this connection.
	external, err := core.PickCipher("CHACHA20-IETF-POLY1305", nil, secret)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.session.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	interop := external.StreamConn(raw)
	defer interop.Close()
	_ = interop.SetDeadline(time.Now().Add(time.Second))
	request := append(socks.ParseAddr("service.example:443"), []byte("independent implementation")...)
	if _, err = interop.Write(request); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("independent implementation"))
	if _, err = io.ReadFull(interop, buf); err != nil || string(buf) != "independent implementation" {
		t.Fatal("SS interoperability", err)
	}
	if calls.Load() != 3 {
		t.Fatal("unexpected target dial count", calls.Load())
	}
	revoked.Store(true)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, e = conn.Read(make([]byte, 1))
	if e == nil {
		t.Fatal("revoked data")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("revoked server workers leaked")
	}
}

func TestShadowsocksReplayAndReflectionNeverEvictSalts(t *testing.T) {
	salts := &shadowsocksSalts{}
	salt := make([]byte, 32)
	salt[0] = 1
	if err := salts.claim(salt); err != nil {
		t.Fatal(err)
	}
	if err := salts.claim(salt); err == nil {
		t.Fatal("replayed salt accepted")
	}
	key, _ := shadowsocksKey(base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	var encoded bytes.Buffer
	raw := &ssBufferConn{Reader: &encoded, Writer: &encoded}
	sender := newShadowsocksConn(raw, key, salts)
	if _, err := sender.Write([]byte("reflection")); err != nil {
		t.Fatal(err)
	}
	reflected := newShadowsocksConn(raw, key, salts)
	if _, err := reflected.Read(make([]byte, 32)); err == nil {
		t.Fatal("reflected ciphertext accepted")
	}
	var exhausted atomic.Bool
	salts.exhausted = func() { exhausted.Store(true) }
	for len(salts.seen) < shadowsocksSaltLimit {
		var s [32]byte
		n := len(salts.seen) + 100
		s[0] = byte(n)
		s[1] = byte(n >> 8)
		s[2] = byte(n >> 16)
		if err := salts.claim(s[:]); err != nil {
			t.Fatal(err)
		}
	}
	if err := salts.claim(make([]byte, 32)); err == nil || !exhausted.Load() {
		t.Fatal("salt capacity did not force rotation")
	}
	if err := salts.claim(salt); err == nil {
		t.Fatal("old salt was evicted")
	}
}

type ssBufferConn struct {
	io.Reader
	io.Writer
}

func (*ssBufferConn) Close() error                     { return nil }
func (*ssBufferConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*ssBufferConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*ssBufferConn) SetDeadline(time.Time) error      { return nil }
func (*ssBufferConn) SetReadDeadline(time.Time) error  { return nil }
func (*ssBufferConn) SetWriteDeadline(time.Time) error { return nil }

func TestShadowsocksRejectsWrongSessionSecret(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	a, b := sshTestTCP(t)
	defer a.Close()
	defer b.Close()
	secret := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	var calls atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- ServeShadowsocks(ctx, b, secret, StreamServiceOptions{Current: func() error { return nil }, Dial: func(context.Context, string) (net.Conn, error) { calls.Add(1); return nil, errors.New("unexpected") }})
	}()
	client, e := NewShadowsocksClient(ctx, a, base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)))
	if e != nil {
		t.Fatal(e)
	}
	if e = client.Probe(ctx); e == nil {
		t.Fatal("wrong key authenticated")
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not close")
	}
	if calls.Load() != 0 {
		t.Fatal("unauthenticated target dial")
	}
}

func TestShadowsocksServerRejectsReplayedEncryptedRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	a, b := sshTestTCP(t)
	secret := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32))
	var calls atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- ServeShadowsocks(ctx, b, secret, StreamServiceOptions{Current: func() error { return nil }, Dial: func(context.Context, string) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("target deliberately unavailable")
		}})
	}()
	session, e := yamux.Client(a, mux.Config())
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	key, _ := shadowsocksKey(secret)
	var wire bytes.Buffer
	encoder := newShadowsocksConn(&ssBufferConn{Reader: &wire, Writer: &wire}, key, &shadowsocksSalts{})
	if _, e = encoder.Write(socks.ParseAddr("service.example:443")); e != nil {
		t.Fatal(e)
	}
	request := bytes.Clone(wire.Bytes())
	for i := 0; i < 2; i++ {
		c, e := session.OpenStream()
		if e != nil {
			t.Fatal(e)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, e = c.Write(request); e != nil {
			t.Fatal(e)
		}
		_, _ = c.Read(make([]byte, 1))
		c.Close()
	}
	if calls.Load() != 1 {
		t.Fatal("replayed request reached target executor", calls.Load())
	}
	session.Close()
	<-done
}
