package connectivity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"stunturn/internal/transport/stream"
)

// SSH is a stream executor. It neither creates a public SSH daemon nor grants
// shell/exec/remote-forward access. Its peer key must come from authenticated
// signaling; the application's Dial callback must enforce target policy and
// shared resource limits throughout actual socket I/O.
type SSHKey struct{ signer ssh.Signer }

func NewSSHKey() (*SSHKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromKey(key)
	return &SSHKey{signer: s}, err
}
func (k *SSHKey) Public() string {
	return base64.RawStdEncoding.EncodeToString(k.signer.PublicKey().Marshal())
}
func sshPeer(raw string) (ssh.PublicKey, error) {
	if len(raw) > 256 {
		return nil, errors.New("SSH peer key too large")
	}
	b, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("invalid SSH peer key")
	}
	k, err := ssh.ParsePublicKey(b)
	if err != nil || k.Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("unsupported SSH peer key")
	}
	return k, nil
}
func sshConfig() ssh.Config {
	a := ssh.SupportedAlgorithms()
	return ssh.Config{KeyExchanges: a.KeyExchanges, Ciphers: a.Ciphers, MACs: a.MACs}
}
func sameSSHKey(a, b ssh.PublicKey) bool {
	return subtle.ConstantTimeCompare(a.Marshal(), b.Marshal()) == 1
}

type SSHClient struct {
	client *ssh.Client
	stop   func() bool
	once   sync.Once
}

func NewSSHClient(ctx context.Context, c net.Conn, key *SSHKey, remote string) (*SSHClient, error) {
	if c == nil || key == nil || key.signer == nil {
		return nil, errors.New("SSH transport and identity required")
	}
	peer, err := sshPeer(remote)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err = c.SetDeadline(deadline); err != nil {
		stop()
		c.Close()
		return nil, err
	}
	cfg := &ssh.ClientConfig{Config: sshConfig(), User: "omnilink", Auth: []ssh.AuthMethod{ssh.PublicKeys(key.signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if !sameSSHKey(k, peer) {
			return errors.New("SSH peer identity mismatch")
		}
		return nil
	}}
	conn, channels, requests, err := ssh.NewClientConn(c, "omnilink", cfg)
	if err != nil {
		stop()
		c.Close()
		return nil, err
	}
	if err = c.SetDeadline(time.Time{}); err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	return &SSHClient{client: ssh.NewClient(conn, channels, requests), stop: stop}, nil
}
func (s *SSHClient) Close() error {
	var err error
	s.once.Do(func() { s.stop(); err = s.client.Close() })
	return err
}
func (s *SSHClient) Wait() error { return s.client.Wait() }
func (s *SSHClient) Dial(ctx context.Context, address string) (net.Conn, error) {
	return s.client.DialContext(ctx, "tcp", address)
}
func (s *SSHClient) Probe(ctx context.Context) error {
	done := make(chan error, 1)
	go func() {
		ok, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil)
		if err == nil && !ok {
			err = errors.New("SSH peer rejected health check")
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		s.Close()
		<-done
		return ctx.Err()
	}
}

type SSHServerOptions struct {
	Current func() error
	Dial    func(context.Context, string) (net.Conn, error)
	Ready   func()
}

// ServeSSH rejects every channel except direct-tcpip and bounds in-flight
// channels before performing DNS/dial. Target authorization belongs to Dial;
// Current also fences idle sessions and all encrypted transport I/O.
func ServeSSH(ctx context.Context, c net.Conn, key *SSHKey, remote string, o SSHServerOptions) error {
	if c == nil || key == nil || key.signer == nil || o.Current == nil || o.Dial == nil {
		return errors.New("SSH requires identity, authorization and target executor")
	}
	peer, err := sshPeer(remote)
	if err != nil {
		return err
	}
	if err = o.Current(); err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	c = stream.Guard(run, c, o.Current, nil)
	defer c.Close()
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := run.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err = c.SetDeadline(deadline); err != nil {
		return err
	}
	cfg := &ssh.ServerConfig{Config: sshConfig(), MaxAuthTries: 2, PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519}, PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "omnilink" || !sameSSHKey(k, peer) {
			return nil, errors.New("SSH peer identity mismatch")
		}
		return nil, o.Current()
	}}
	cfg.AddHostKey(key.signer)
	conn, channels, requests, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = c.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if err = o.Current(); err != nil {
		return err
	}
	if o.Ready != nil {
		o.Ready()
	}
	var workers sync.WaitGroup
	defer func() { cancel(); conn.Close(); workers.Wait() }()
	workers.Add(1)
	go func() {
		defer workers.Done()
		for r := range requests {
			ok := r.Type == "keepalive@openssh.com" && len(r.Payload) == 0 && o.Current() == nil
			r.Reply(ok, nil)
		}
	}()
	slots := make(chan struct{}, 32)
	for ch := range channels {
		if ch.ChannelType() != "direct-tcpip" {
			ch.Reject(ssh.UnknownChannelType, "unsupported channel")
			continue
		}
		var request struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if len(ch.ExtraData()) > 1024 || ssh.Unmarshal(ch.ExtraData(), &request) != nil || request.Port == 0 || request.Port > 65535 || len(request.Host) == 0 || len(request.Host) > 253 || strings.ContainsAny(request.Host, "\x00\r\n") {
			ch.Reject(ssh.ConnectionFailed, "invalid target")
			continue
		}
		if o.Current() != nil {
			ch.Reject(ssh.Prohibited, "authorization unavailable")
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			ch.Reject(ssh.ResourceShortage, "channel limit")
			continue
		}
		workers.Add(1)
		go func(ch ssh.NewChannel, address string) {
			defer workers.Done()
			defer func() { <-slots }()
			out, e := o.Dial(run, address)
			if e != nil {
				ch.Reject(ssh.Prohibited, "target unavailable")
				return
			}
			defer out.Close()
			if o.Current() != nil {
				ch.Reject(ssh.Prohibited, "authorization unavailable")
				return
			}
			channel, reqs, e := ch.Accept()
			if e != nil {
				return
			}
			defer channel.Close()
			done := make(chan struct{})
			go func() { defer close(done); ssh.DiscardRequests(reqs) }()
			defer func() { channel.Close(); <-done }()
			incoming := &sshChannelConn{Channel: channel, local: c.LocalAddr(), remote: c.RemoteAddr()}
			stream.Bridge(run, incoming, out)
		}(ch, net.JoinHostPort(request.Host, strconv.Itoa(int(request.Port))))
	}
	return conn.Wait()
}

// SSH channels provide half-close. Per-flow deadlines belong to the authorized
// target socket; cancellation closes the parent session and all channels.
type sshChannelConn struct {
	ssh.Channel
	local, remote net.Addr
}

func (c *sshChannelConn) LocalAddr() net.Addr  { return c.local }
func (c *sshChannelConn) RemoteAddr() net.Addr { return c.remote }
func (c *sshChannelConn) SetDeadline(time.Time) error {
	return errors.New("SSH channel deadlines unsupported")
}
func (c *sshChannelConn) SetReadDeadline(time.Time) error {
	return errors.New("SSH channel deadlines unsupported")
}
func (c *sshChannelConn) SetWriteDeadline(time.Time) error {
	return errors.New("SSH channel deadlines unsupported")
}
