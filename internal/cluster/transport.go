package cluster

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/raft"
	"github.com/hashicorp/yamux"

	"stunturn/internal/httpx"
	"stunturn/internal/security"
	"stunturn/internal/transport/mux"
)

type Endpoint struct {
	URL string `json:"url"`
	Pin string `json:"pin"`
}
type Peer struct {
	ID         string `json:"id"`
	URL        string `json:"url,omitempty"`
	Pin        string `json:"pin,omitempty"`
	PublicKey  string `json:"public_key"`
	ControlURL string `json:"control_url,omitempty"`
	ControlPin string `json:"control_pin,omitempty"`
	Suffrage   string `json:"suffrage,omitempty"`
}
type Config struct {
	ID        string `json:"id"`
	Network   string `json:"network"`
	Directory string `json:"directory"`
	Bootstrap bool   `json:"bootstrap"`
	Peers     []Peer `json:"peers"`
	// Nil preserves legacy endpoint discovery; an explicit list is independent
	// of consensus membership and may include non-Raft coordinators.
	Coordinators []Endpoint `json:"coordinators"`
	// Optional election preference, never inferred from public/private addresses.
	LeaderPreference []string `json:"leader_preference"`
}
type clusterAddress string

func (a clusterAddress) Network() string { return "omnilink-cluster" }
func (a clusterAddress) String() string  { return string(a) }

type clusterStreams struct {
	ctx             context.Context
	cancel          context.CancelFunc
	config          Config
	key             ed25519.PrivateKey
	mu              sync.Mutex
	sessions        map[string]*yamux.Session
	outbound        map[string]bool
	nonces          map[string]time.Time
	incoming        chan net.Conn
	controlIncoming chan net.Conn
	handshakes      chan struct{}
	trustMu         sync.RWMutex
	trusted         map[string]Peer
	dialing         map[string]bool
	diagnostics     map[string]TransportDiagnostic
}

func newClusterStreams(ctx context.Context, c Config, key ed25519.PrivateKey) (*clusterStreams, error) {
	if len(c.Peers) == 0 || c.ID == "" || len(c.Network) < 16 || len(c.Network) > 128 || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("cluster requires members, network ID and local identity")
	}
	seen := map[string]bool{}
	self := false
	voters := 0
	for _, p := range c.Peers {
		if ValidateMemberID(p.ID) != nil || seen[p.ID] {
			return nil, errors.New("invalid cluster member ID")
		}
		seen[p.ID] = true
		if p.Suffrage != "" && p.Suffrage != "voter" && p.Suffrage != "nonvoter" {
			return nil, errors.New("invalid cluster member suffrage")
		}
		if p.Suffrage != "nonvoter" {
			voters++
		}
		pub, err := base64.RawURLEncoding.DecodeString(p.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("invalid cluster member public key")
		}
		if p.ID == c.ID {
			self = true
			if !ed25519.PublicKey(pub).Equal(key.Public()) {
				return nil, errors.New("cluster identity does not match local node key")
			}
		}
		if p.URL != "" {
			if !validEndpoint(Endpoint{p.URL, p.Pin}) {
				return nil, errors.New("cluster transport needs pinned HTTPS")
			}
		}
		if p.ControlURL != "" {
			if !validEndpoint(Endpoint{p.ControlURL, p.ControlPin}) {
				return nil, errors.New("cluster coordinator needs pinned HTTPS")
			}
		}
	}
	if !self || voters == 0 {
		return nil, errors.New("cluster requires self membership and at least one voter")
	}
	for _, e := range c.Coordinators {
		if !validEndpoint(e) {
			return nil, errors.New("coordinator discovery needs pinned HTTPS")
		}
	}
	preferred := map[string]bool{}
	for _, id := range c.LeaderPreference {
		if !seen[id] || preferred[id] {
			return nil, errors.New("invalid preferred leader")
		}
		preferred[id] = true
		for _, p := range c.Peers {
			if p.ID == id && p.Suffrage == "nonvoter" {
				return nil, errors.New("nonvoter cannot be a preferred leader")
			}
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	trusted := map[string]Peer{}
	for _, p := range c.Peers {
		trusted[p.ID] = p
	}
	return &clusterStreams{ctx: ctx, cancel: cancel, config: cloneConfig(c), key: append(ed25519.PrivateKey(nil), key...), sessions: map[string]*yamux.Session{}, outbound: map[string]bool{}, nonces: map[string]time.Time{}, incoming: make(chan net.Conn, 64), controlIncoming: make(chan net.Conn, 64), handshakes: make(chan struct{}, 128), trusted: trusted, dialing: map[string]bool{}, diagnostics: map[string]TransportDiagnostic{}}, nil
}

func validEndpoint(e Endpoint) bool {
	_, err := security.NormalizeOrigin(e.URL)
	pin, pinErr := hex.DecodeString(e.Pin)
	return err == nil && pinErr == nil && len(pin) == 32
}

func cloneConfig(c Config) Config {
	c.Peers = append([]Peer{}, c.Peers...)
	if c.Coordinators != nil {
		c.Coordinators = append([]Endpoint{}, c.Coordinators...)
	}
	if c.LeaderPreference != nil {
		c.LeaderPreference = append([]string{}, c.LeaderPreference...)
	}
	return c
}
func (s *clusterStreams) peer(id string) (Peer, bool) {
	s.trustMu.RLock()
	defer s.trustMu.RUnlock()
	p, ok := s.trusted[id]
	return p, ok
}
func (s *clusterStreams) proof(from, to, timestamp, nonce string) []byte {
	return []byte("omnilink-raft-v1\n" + s.config.Network + "\n" + from + "\n" + to + "\n" + timestamp + "\n" + nonce)
}
func (s *clusterStreams) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Cluster-Member")
	peer, ok := s.peer(id)
	ts := r.Header.Get("X-Cluster-Time")
	nonce := r.Header.Get("X-Cluster-Nonce")
	stamp, err := strconv.ParseInt(ts, 10, 64)
	if !ok || id == s.config.ID || err != nil || time.Since(time.Unix(stamp, 0)) > time.Minute || time.Until(time.Unix(stamp, 0)) > time.Minute || len(nonce) != 48 {
		httpx.Error(w, 401, errors.New("invalid cluster identity"))
		return
	}
	pub, _ := base64.RawURLEncoding.DecodeString(peer.PublicKey)
	signature, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Cluster-Signature"))
	if err != nil || !ed25519.Verify(pub, s.proof(id, s.config.ID, ts, nonce), signature) {
		httpx.Error(w, 401, errors.New("invalid cluster signature"))
		return
	}
	s.mu.Lock()
	now := time.Now()
	for n, at := range s.nonces {
		if now.Sub(at) > 2*time.Minute {
			delete(s.nonces, n)
		}
	}
	_, replayed := s.nonces[id+nonce]
	if !replayed && len(s.nonces) < 4096 {
		s.nonces[id+nonce] = now
	} else {
		replayed = true
	}
	s.mu.Unlock()
	if replayed {
		httpx.Error(w, 401, errors.New("cluster request replayed"))
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	s.attach(id, ws, false)
}
func (s *clusterStreams) attach(id string, ws *websocket.Conn, client bool) {
	ws.SetReadLimit(8 << 20)
	conn := websocket.NetConn(s.ctx, ws, websocket.MessageBinary)
	cfg := mux.Config()
	var sess *yamux.Session
	var err error
	if client {
		sess, err = yamux.Client(conn, cfg)
	} else {
		sess, err = yamux.Server(conn, cfg)
	}
	if err != nil {
		conn.Close()
		return
	}
	defer sess.Close()
	s.trustMu.RLock()
	if _, ok := s.trusted[id]; !ok {
		s.trustMu.RUnlock()
		return
	}
	s.mu.Lock()
	previous := s.sessions[id]
	if previous != nil && !previous.IsClosed() {
		// Both sides choose the same physical connection if they dial at once.
		// A working one-way connection is retained when no alternative exists.
		preferredOutbound := s.config.ID < id
		if s.outbound[id] == preferredOutbound || client != preferredOutbound {
			s.mu.Unlock()
			s.trustMu.RUnlock()
			return
		}
	}
	s.diagnostics[id] = TransportDiagnostic{State: "connected", Updated: time.Now().UTC()}
	s.sessions[id] = sess
	s.outbound[id] = client
	s.mu.Unlock()
	s.trustMu.RUnlock()
	if previous != nil {
		previous.Close()
	}
	defer func() {
		s.mu.Lock()
		if s.sessions[id] == sess {
			delete(s.sessions, id)
			delete(s.outbound, id)
		}
		s.mu.Unlock()
	}()
	stop := context.AfterFunc(s.ctx, func() { sess.Close() })
	defer stop()
	for {
		c, err := sess.Accept()
		if err != nil {
			return
		}
		s.dispatch(c)
	}
}
func (s *clusterStreams) start() {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			s.trustMu.RLock()
			peers := []Peer{}
			for _, p := range s.trusted {
				peers = append(peers, p)
			}
			s.trustMu.RUnlock()
			for _, p := range peers {
				if p.ID == s.config.ID || len(transportEndpoints(p)) == 0 {
					continue
				}
				s.mu.Lock()
				running := s.dialing[p.ID]
				if !running {
					s.dialing[p.ID] = true
				}
				s.mu.Unlock()
				if !running {
					go s.dialPeer(p.ID)
				}
			}
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
func (s *clusterStreams) dialPeer(id string) {
	defer func() { s.mu.Lock(); delete(s.dialing, id); s.mu.Unlock() }()
	for s.ctx.Err() == nil {
		p, ok := s.peer(id)
		if !ok || len(transportEndpoints(p)) == 0 {
			return
		}
		s.mu.Lock()
		session := s.sessions[id]
		connected := session != nil && !session.IsClosed()
		s.mu.Unlock()
		if !connected {
			for _, endpoint := range transportEndpoints(p) {
				client, err := security.PinnedClient(endpoint.URL, endpoint.Pin)
				if err == nil {
					timestamp := strconv.FormatInt(time.Now().Unix(), 10)
					nonce := security.RandomID()
					signature := ed25519.Sign(s.key, s.proof(s.config.ID, id, timestamp, nonce))
					headers := http.Header{"X-Cluster-Member": {s.config.ID}, "X-Cluster-Time": {timestamp}, "X-Cluster-Nonce": {nonce}, "X-Cluster-Signature": {base64.RawURLEncoding.EncodeToString(signature)}}
					dial, stop := context.WithTimeout(s.ctx, 8*time.Second)
					ws, response, err := websocket.Dial(dial, "wss"+strings.TrimPrefix(endpoint.URL, "https")+"/cluster/transport", &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers})
					stop()
					s.recordDial(id, response, err)
					if err == nil {
						current, trusted := s.peer(id)
						if trusted && current == p {
							s.attach(id, ws, true)
						}
						ws.CloseNow()
					}
					client.CloseIdleConnections()
					s.mu.Lock()
					active := s.sessions[id]
					connected = active != nil && !active.IsClosed()
					s.mu.Unlock()
					if connected || s.ctx.Err() != nil {
						break
					}
				}
			}
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
func (s *clusterStreams) Accept() (net.Conn, error) {
	select {
	case c := <-s.incoming:
		return c, nil
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (s *clusterStreams) Close() error {
	s.cancel()
	s.mu.Lock()
	for _, session := range s.sessions {
		session.Close()
	}
	s.mu.Unlock()
	return nil
}
func (s *clusterStreams) Addr() net.Addr { return clusterAddress(s.config.ID) }
func (s *clusterStreams) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	if _, ok := s.peer(string(address)); !ok {
		return nil, errors.New("unknown voter")
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		session := s.sessions[string(address)]
		s.mu.Unlock()
		if session != nil && !session.IsClosed() {
			return session.Open()
		}
		select {
		case <-s.ctx.Done():
			return nil, net.ErrClosed
		case <-timer.C:
			return nil, fmt.Errorf("voter %s unavailable", address)
		case <-ticker.C:
		}
	}
}

var memberPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ValidateMemberID is shared by installation and consensus admission. An ID is
// a stable identity, not a display name or a deployment role.
func ValidateMemberID(id string) error {
	if !memberPattern.MatchString(id) {
		return errors.New("Raft 成员 ID 须为 1–63 位，以小写字母开头，仅含小写字母、数字和连字符")
	}
	return nil
}
