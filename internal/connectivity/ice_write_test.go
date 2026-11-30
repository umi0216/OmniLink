package connectivity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/turn/v5"
)

func TestICEWriteBudgetClosesBlockedStreamAndQueuedWriters(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	c := &iceWriteConn{Conn: a, timeout: 100 * time.Millisecond}
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { _, err := c.Write([]byte("blocked")); results <- err }()
	}
	// Clearing a caller deadline must never remove the active write's budget.
	for i := 0; i < 10; i++ {
		_ = c.SetWriteDeadline(time.Time{})
		time.Sleep(time.Millisecond)
	}
	deadline := time.After(time.Second)
	for i := 0; i < 8; i++ {
		select {
		case err := <-results:
			if err == nil {
				t.Fatal("blocked stream accepted write")
			}
		case <-deadline:
			t.Fatal("writers did not terminate")
		}
	}
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("failed stream not closed", err)
	}
}

func TestICEWriteBudgetHonorsEarlierCallerDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	c := &iceWriteConn{Conn: a, timeout: time.Minute}
	_ = c.SetDeadline(time.Now().Add(30 * time.Millisecond))
	done := make(chan error, 1)
	go func() { _, err := c.Write([]byte("blocked")); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("deadline ignored")
		}
	case <-time.After(time.Second):
		t.Fatal("caller deadline extended")
	}
}

// Pause reads after TURN allocation. Once paused, the server can finish at most
// one already-running Read; the client then fills the actual TCP send buffer.
// This recreates the live shutdown hang without firewall or routing changes.
type icePausedListener struct {
	net.Listener
	paused atomic.Bool
	resume chan struct{}
	mu     sync.Mutex
	conns  []net.Conn
}
type icePausedRead struct {
	net.Conn
	owner *icePausedListener
}

func (c *icePausedRead) Read(p []byte) (int, error) {
	if c.owner.paused.Load() {
		<-c.owner.resume
	}
	return c.Conn.Read(p)
}
func (l *icePausedListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	_ = c.(*net.TCPConn).SetReadBuffer(1024)
	l.mu.Lock()
	l.conns = append(l.conns, c)
	l.mu.Unlock()
	return &icePausedRead{Conn: c, owner: l}, nil
}
func (l *icePausedListener) release() {
	close(l.resume)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
}

type iceCaptureNet struct {
	*iceNet
	captured chan *iceTCPConn
}

func (n *iceCaptureNet) DialTCP(network string, l, r *net.TCPAddr) (transport.TCPConn, error) {
	c, e := n.iceNet.DialTCP(network, l, r)
	if e != nil {
		return nil, e
	}
	tcp := c.(*iceTCPConn)
	tcp.writer.timeout = 200 * time.Millisecond
	_ = tcp.SetWriteBuffer(1024)
	n.captured <- tcp
	return tcp, nil
}

func TestICECloseJoinsTURNWorkersWhenTCPPeerStopsReading(t *testing.T) {
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := &icePausedListener{Listener: raw, resume: make(chan struct{})}
	defer listener.release()
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "test", AuthHandler: func(a *turn.RequestAttributes) (string, []byte, bool) {
			return a.Username, turn.GenerateAuthKey(a.Username, "test", "secret"), true
		},
		ListenerConfigs: []turn.ListenerConfig{{Listener: listener, RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.ParseIP("127.0.0.1"), Address: "127.0.0.1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	n, err := newICENet()
	if err != nil {
		t.Fatal(err)
	}
	underlay := &iceCaptureNet{iceNet: n, captured: make(chan *iceTCPConn, 1)}
	url, err := stun.ParseURI("turn:" + raw.Addr().String() + "?transport=tcp")
	if err != nil {
		t.Fatal(err)
	}
	url.Username = "test"
	url.Password = "secret"
	a, err := ice.NewAgent(&ice.AgentConfig{Net: underlay, Urls: []*stun.URI{url}, CandidateTypes: []ice.CandidateType{ice.CandidateTypeRelay}, NetworkTypes: []ice.NetworkType{ice.NetworkTypeUDP4}, MulticastDNSMode: ice.MulticastDNSModeDisabled})
	if err != nil {
		t.Fatal(err)
	}
	// Safety cleanup also makes a failing pre-fix regression terminate promptly.
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err = Gather(ctx, a, "unused"); err != nil {
		t.Fatal(err)
	}
	c := <-underlay.captured
	defer c.Close()
	listener.paused.Store(true)
	written := make(chan error, 1)
	go func() { _, e := c.Write(bytes.Repeat([]byte{0}, 8<<20)); written <- e }()
	time.Sleep(20 * time.Millisecond)
	closed := make(chan struct{})
	go func() { _ = a.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("ICE Close blocked behind TURN cleanup write")
	}
	select {
	case err = <-written:
		if err == nil {
			t.Fatal("blackholed stream did not time out")
		}
	case <-time.After(time.Second):
		t.Fatal("writer leaked")
	}
}
