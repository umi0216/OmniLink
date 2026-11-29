package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"stunturn/internal/security"
)

const InternalPrefix = "/internal/omnilink/"
const MaxMessage = 8 << 20

// Endpoint trust is provisioned independently of online registration and Raft
// quorum. Roles grant access to internal APIs; membership alone does not.
type Peer struct {
	DiscoverURL string   `json:"discover_url,omitempty"`
	DiscoverPin string   `json:"discover_pin,omitempty"`
	ID          string   `json:"id"`
	URL         string   `json:"url"`
	Pin         string   `json:"pin"`
	PublicKey   string   `json:"public_key"`
	Roles       []string `json:"roles"`
}

func (p Peer) Has(role string) bool {
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

type Channel struct {
	ID               string
	Network          string
	Key              ed25519.PrivateKey
	Peers            func() []Peer
	mu               sync.Mutex
	nonces           map[string]time.Time
	Now              func() time.Time
	DialPeer         func(context.Context, string) (net.Conn, error)
	UsePeerTransport func(string) bool
}

func NewChannel(id, network string, key ed25519.PrivateKey, peers func() []Peer) (*Channel, error) {
	if id == "" || len(network) < 16 || len(key) != ed25519.PrivateKeySize || peers == nil {
		return nil, errors.New("invalid control channel identity")
	}
	if err := ValidatePeers(peers()); err != nil {
		return nil, err
	}
	return &Channel{ID: id, Network: network, Key: append(ed25519.PrivateKey(nil), key...), Peers: peers, nonces: map[string]time.Time{}, Now: time.Now}, nil
}

func ValidatePeers(peers []Peer) error {
	seen := map[string]bool{}
	for _, p := range peers {
		if p.ID == "" || seen[p.ID] {
			return errors.New("duplicate or empty control identity")
		}
		seen[p.ID] = true
		key, err := base64.RawURLEncoding.DecodeString(p.PublicKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return errors.New("invalid control public key")
		}
		for _, endpoint := range [][2]string{{p.URL, p.Pin}, {p.DiscoverURL, p.DiscoverPin}} {
			if endpoint[0] == "" {
				continue
			}
			if _, err := security.NormalizeOrigin(endpoint[0]); err != nil {
				return err
			}
			pin, err := hex.DecodeString(endpoint[1])
			if err != nil || len(pin) != 32 {
				return errors.New("invalid control certificate pin")
			}
		}
		roles := map[string]bool{}
		for _, role := range p.Roles {
			switch role {
			case "controller", "coordinator", "gateway", "relay", "router", "agent":
			default:
				return errors.New("invalid control role")
			}
			if roles[role] {
				return errors.New("duplicate control role")
			}
			roles[role] = true
		}
		if len(roles) == 0 {
			return errors.New("control peer requires an authorized role")
		}
	}
	return nil
}

func (c *Channel) Peer(id string) (Peer, bool) {
	for _, p := range c.Peers() {
		if p.ID == id {
			return p, true
		}
	}
	return Peer{}, false
}

func (c *Channel) proof(from, to, method, uri, stamp, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(strings.Join([]string{"omnilink-internal-v1", c.Network, from, to, method, uri, stamp, nonce, hex.EncodeToString(sum[:])}, "\n"))
}

func (c *Channel) Headers(to, method, uri string, body []byte) (http.Header, error) {
	if !strings.HasPrefix(uri, InternalPrefix) || strings.ContainsAny(uri, "\r\n") || len(body) > MaxMessage {
		return nil, errors.New("invalid internal request")
	}
	stamp := c.Now().UTC().Format(time.RFC3339Nano)
	nonce := security.RandomID()
	signature := ed25519.Sign(c.Key, c.proof(c.ID, to, method, uri, stamp, nonce, body))
	return http.Header{"X-Omnilink-From": {c.ID}, "X-Omnilink-To": {to}, "X-Omnilink-Time": {stamp}, "X-Omnilink-Nonce": {nonce}, "X-Omnilink-Signature": {base64.RawURLEncoding.EncodeToString(signature)}}, nil
}

// Authenticate checks the entire request, including destination, method, URI
// and body. It restores Body so the authenticated handler can decode it.
func (c *Channel) Authenticate(r *http.Request) (Peer, error) {
	from, to := r.Header.Get("X-Omnilink-From"), r.Header.Get("X-Omnilink-To")
	p, ok := c.Peer(from)
	stamp, nonce := r.Header.Get("X-Omnilink-Time"), r.Header.Get("X-Omnilink-Nonce")
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if !ok || to != c.ID || err != nil || len(nonce) != 48 || !strings.HasPrefix(r.URL.RequestURI(), InternalPrefix) {
		return Peer{}, errors.New("invalid internal identity")
	}
	now := c.Now()
	if now.Sub(at) > time.Minute || at.Sub(now) > time.Minute {
		return Peer{}, errors.New("expired internal proof")
	}
	var body []byte
	if r.Body != nil {
		body, err = io.ReadAll(io.LimitReader(r.Body, MaxMessage+1))
		r.Body.Close()
		if err != nil || len(body) > MaxMessage {
			return Peer{}, errors.New("internal request too large")
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	pub, pubErr := base64.RawURLEncoding.DecodeString(p.PublicKey)
	sig, sigErr := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Omnilink-Signature"))
	if pubErr != nil || len(pub) != ed25519.PublicKeySize || sigErr != nil || !ed25519.Verify(pub, c.proof(from, to, r.Method, r.URL.RequestURI(), stamp, nonce, body), sig) {
		return Peer{}, errors.New("invalid internal signature")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, t := range c.nonces {
		if now.Sub(t) > 2*time.Minute {
			delete(c.nonces, id)
		}
	}
	id := from + ":" + nonce
	if _, seen := c.nonces[id]; seen || len(c.nonces) >= 8192 {
		return Peer{}, errors.New("replayed internal request or replay cache full")
	}
	c.nonces[id] = now
	return p, nil
}

func (c *Channel) Request(ctx context.Context, to, method, uri string, body []byte) (*http.Response, error) {
	client, origin, err := c.Client(to)
	if err != nil {
		return nil, err
	}
	headers, err := c.Headers(to, method, uri, body)
	if err != nil {
		client.CloseIdleConnections()
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+uri, bytes.NewReader(body))
	if err != nil {
		client.CloseIdleConnections()
		return nil, err
	}
	req.Header = headers
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		client.CloseIdleConnections()
		return nil, fmt.Errorf("control peer %s: %w", to, err)
	}
	response.Body = &channelBody{ReadCloser: response.Body, closeIdle: client.CloseIdleConnections}
	return response, nil
}

type channelBody struct {
	io.ReadCloser
	closeIdle func()
}

func (b *channelBody) Close() error { err := b.ReadCloser.Close(); b.closeIdle(); return err }

func (c *Channel) Client(to string) (*http.Client, string, error) {
	p, ok := c.Peer(to)
	if !ok {
		return nil, "", errors.New("unknown control peer")
	}
	if c.DialPeer != nil && c.UsePeerTransport != nil && c.UsePeerTransport(to) {
		transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return c.DialPeer(ctx, to) }, ResponseHeaderTimeout: 10 * time.Second}
		return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("control redirect rejected") }}, "http://control.invalid", nil
	}
	client, err := security.PinnedClient(p.URL, p.Pin)
	return client, p.URL, err
}
