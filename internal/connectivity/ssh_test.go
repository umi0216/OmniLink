package connectivity

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"stunturn/internal/transport/stream"
)

func sshTestTCP(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	a, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	b, e := l.Accept()
	if e != nil {
		a.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}
func TestSSHStreamPolicyAndRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a, b := sshTestTCP(t)
	clientKey, _ := NewSSHKey()
	serverKey, _ := NewSSHKey()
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
		done <- ServeSSH(ctx, b, serverKey, clientKey.Public(), StreamServiceOptions{Current: current, Dial: func(ctx context.Context, target string) (net.Conn, error) {
			calls.Add(1)
			if target != "service.example:443" {
				return nil, errors.New("denied target")
			}
			left, right := net.Pipe()
			go func() { defer right.Close(); io.Copy(right, right) }()
			return stream.Guard(ctx, left, current, nil), nil
		}})
	}()
	client, e := NewSSHClient(ctx, a, clientKey, serverKey.Public())
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if e = client.Probe(ctx); e != nil {
		t.Fatal(e)
	}
	c, e := client.Dial(ctx, "service.example:443")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for i := 0; i < 4; i++ {
		if _, e = c.Write([]byte("hello")); e != nil {
			t.Fatal(e)
		}
		p := make([]byte, 5)
		if _, e = io.ReadFull(c, p); e != nil || string(p) != "hello" {
			t.Fatal("stream mismatch", e)
		}
	}
	if _, e = client.Dial(ctx, "forbidden.example:443"); e == nil {
		t.Fatal("target policy bypassed")
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected target dials", calls.Load())
	}
	for _, kind := range []string{"session", "forwarded-tcpip", "tun@openssh.com"} {
		if ch, _, e := client.client.OpenChannel(kind, nil); e == nil {
			ch.Close()
			t.Fatal("unsupported channel accepted", kind)
		}
	}
	if ok, _, e := client.client.SendRequest("tcpip-forward", true, ssh.Marshal(struct {
		Host string
		Port uint32
	}{"127.0.0.1", 10000})); e != nil || ok {
		t.Fatal("remote listener accepted", ok, e)
	}
	revoked.Store(true)
	read := make(chan error, 1)
	go func() { _, e := c.Read(make([]byte, 1)); read <- e }()
	select {
	case e := <-read:
		if e == nil {
			t.Fatal("revoked channel remained open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle revocation did not close SSH")
	}
	if _, e = client.Dial(ctx, "service.example:443"); e == nil {
		t.Fatal("new revoked channel accepted")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SSH workers did not stop")
	}
}
func TestSSHRejectsUnpinnedIdentity(t *testing.T) {
	for _, side := range []string{"host", "client"} {
		t.Run(side, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			a, b := sshTestTCP(t)
			ck, _ := NewSSHKey()
			sk, _ := NewSSHKey()
			wrong, _ := NewSSHKey()
			host, consumer := sk.Public(), ck.Public()
			if side == "host" {
				host = wrong.Public()
			} else {
				consumer = wrong.Public()
			}
			done := make(chan error, 1)
			var called atomic.Bool
			go func() {
				done <- ServeSSH(ctx, b, sk, consumer, StreamServiceOptions{Current: func() error { return nil }, Dial: func(context.Context, string) (net.Conn, error) { called.Store(true); return nil, errors.New("unused") }})
			}()
			c, e := NewSSHClient(ctx, a, ck, host)
			if e == nil {
				c.Close()
				t.Fatal("untrusted identity accepted")
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("identity failure did not close server")
			}
			if called.Load() {
				t.Fatal("dial before authentication")
			}
		})
	}
}
func TestSSHUnavailableAuthorizationAndInvalidKeys(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := sshTestTCP(t)
	key, _ := NewSSHKey()
	for _, raw := range []string{"", "not a key", "AAAAAA"} {
		if _, e := NewSSHClient(ctx, a, key, raw); e == nil {
			t.Fatal("invalid key accepted")
		}
	}
	called := false
	if e := ServeSSH(ctx, b, key, key.Public(), StreamServiceOptions{Current: func() error { return errors.New("expired") }, Dial: func(context.Context, string) (net.Conn, error) { called = true; return nil, nil }}); e == nil || called {
		t.Fatal("expired admission")
	}
}
