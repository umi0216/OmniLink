package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"stunturn/internal/control"
	"stunturn/internal/discovery"
	"stunturn/internal/httpx"
)

type presenceRecord = discovery.Record[peerReport]
type presenceBatch = discovery.Batch[peerReport]
type forwardedPeerKey struct{}

func (p *nodePlane) coordinatorEndpoints() []CoordinatorEndpoint {
	out := []CoordinatorEndpoint{}
	for _, peer := range p.coordinators() {
		if peer.DiscoverURL != "" {
			out = append(out, CoordinatorEndpoint{URL: peer.DiscoverURL, Pin: peer.DiscoverPin})
		}
	}
	if len(out) == 0 && p.cluster != nil {
		return p.cluster.Endpoints()
	}
	return out
}

func (p *nodePlane) coordinators() []control.Peer {
	var out []control.Peer
	for _, peer := range p.peers() {
		if peer.Has("coordinator") {
			out = append(out, peer)
		}
	}
	return out
}
func (p *nodePlane) localPresence() presenceBatch {
	p.presenceMu.Lock()
	p.sequence++
	seq := p.sequence
	p.presenceMu.Unlock()
	b := presenceBatch{Boot: p.boot, Sequence: seq, Until: p.until(), Nodes: map[string]presenceRecord{}}
	g := p.gateway
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	for id, at := range g.peering.local {
		if time.Since(at) < 20*time.Second {
			b.Nodes[id] = presenceRecord{Report: g.peering.catalog[id], Seen: at}
		}
	}
	return b
}
func (p *nodePlane) acceptPresence(id string, b presenceBatch) error {
	now := time.Now()
	if err := p.directory.Accept(id, b, now); err != nil {
		return err
	}
	g := p.gateway
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	for node, record := range b.Nodes {
		if record.Seen.After(now.Add(5*time.Second)) || now.Sub(record.Seen) >= 20*time.Second {
			continue
		}
		if record.Seen.After(g.peering.seen[node]) && now.Sub(g.peering.local[node]) > 20*time.Second {
			g.peering.catalog[node] = record.Report
			g.peering.seen[node] = record.Seen
		}
	}
	return nil
}
func (p *nodePlane) nodeSources(id string) []string { return p.directory.Sources(id, time.Now()) }
func (p *nodePlane) runOnline(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	changes, unsubscribe := p.store.authority.Subscribe()
	defer unsubscribe()
	for {
		if !p.cached() {
			p.gateway.closeReverse()
			p.gateway.peering.mu.Lock()
			for _, pair := range p.gateway.peering.pairs {
				pair.close()
			}
			p.gateway.peering.mu.Unlock()
		} else {
			p.reconcileAuthorization()
			body, _ := json.Marshal(p.localPresence())
			var wg sync.WaitGroup
			for _, peer := range p.peers() {
				if !peer.Has("coordinator") && !peer.Has("gateway") && !peer.Has("relay") {
					continue
				}
				if peer.ID == p.config.ID {
					continue
				}
				wg.Add(1)
				go func(id string) {
					defer wg.Done()
					request, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
					defer cancel()
					resp, err := p.channel.Request(request, id, "POST", control.InternalPrefix+"presence", body)
					if err == nil {
						io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
						resp.Body.Close()
					}
				}(peer.ID)
			}
			wg.Wait()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-changes:
		}
	}
}
func (p *nodePlane) reconcileAuthorization() {
	g := p.gateway
	d := p.store.snapshot()
	nodes := map[string]bool{}
	rules := map[string]PeerRule{}
	for _, n := range d.Nodes {
		nodes[n.ID] = true
	}
	for id := range g.config.Nodes {
		nodes[id] = true
	}
	for _, r := range g.runtimePeerRules() {
		rules[r.ID] = r
	}
	g.mu.RLock()
	var removed []string
	for id := range g.reverse {
		if !nodes[id] {
			removed = append(removed, id)
		}
	}
	for id := range g.paths {
		if !nodes[id] {
			removed = append(removed, id)
		}
	}
	g.mu.RUnlock()
	for _, id := range removed {
		g.disconnectNode(id)
	}
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	for id, pair := range g.peering.pairs {
		r, ok := rules[id]
		if !ok || !r.Enabled || r.Revision != pair.rule.Revision || !nodes[r.Provider] || !nodes[r.Consumer] {
			pair.close()
		}
	}
}

func (p *nodePlane) dialOnline(ctx context.Context, to, path string) (*websocket.Conn, error) {
	client, origin, err := p.channel.Client(to)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	headers, err := p.channel.Headers(to, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	request, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(request, "ws"+strings.TrimPrefix(origin, "http")+path, &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers})
	if err == nil {
		ws.SetReadLimit(1 << 20)
	}
	return ws, err
}

// Rendezvous ownership is independent of the Raft leader. Both participants
// choose the same reachable coordinator; an existing pair remains there.
func (p *nodePlane) forwardPeer(w http.ResponseWriter, r *http.Request, node string, rule PeerRule) bool {
	ids := []string{p.config.ID}
	for _, peer := range p.peers() {
		if !peer.Has("coordinator") && !peer.Has("relay") {
			continue
		}
		if peer.ID != p.config.ID {
			ids = append(ids, peer.ID)
		}
	}
	score := func(id string) string {
		sum := sha256.Sum256([]byte(rule.ID + "\x00" + id))
		return hex.EncodeToString(sum[:])
	}
	sort.Slice(ids, func(i, j int) bool { return score(ids[i]) > score(ids[j]) })
	for _, id := range ids {
		if id == p.config.ID {
			slog.Info("peer rendezvous selected", "rule", rule.ID, "node", node, "coordinator", p.config.ID, "owner", id, "forwarded", false)
			return false
		}
		query := url.Values{"node": {node}, "rule": {rule.ID}, "revision": {rule.Revision}}
		remote, err := p.dialOnline(r.Context(), id, control.InternalPrefix+"peer?"+query.Encode())
		if err != nil {
			slog.Warn("peer rendezvous unreachable", "rule", rule.ID, "node", node, "coordinator", p.config.ID, "owner", id, "error", err)
			continue
		}
		slog.Info("peer rendezvous selected", "rule", rule.ID, "node", node, "coordinator", p.config.ID, "owner", id, "forwarded", true)
		defer remote.CloseNow()
		local, err := websocket.Accept(w, r, nil)
		if err != nil {
			return true
		}
		defer local.CloseNow()
		local.SetReadLimit(1 << 20)
		bridgeWebSockets(r.Context(), local, remote)
		return true
	}
	return false
}
func bridgeWebSockets(ctx context.Context, a, b *websocket.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	copyFrames := func(from, to *websocket.Conn) {
		defer cancel()
		for {
			kind, data, err := from.Read(ctx)
			if err != nil {
				return
			}
			if to.Write(ctx, kind, data) != nil {
				return
			}
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); copyFrames(a, b) }()
	copyFrames(b, a)
	cancel()
	a.CloseNow()
	b.CloseNow()
	<-done
}
func (p *nodePlane) remoteNodeStream(ctx context.Context, id string) (net.Conn, error) {
	for _, peer := range p.nodeSources(id) {
		ws, err := p.dialOnline(ctx, peer, control.InternalPrefix+"stream?"+url.Values{"node": {id}}.Encode())
		if err == nil {
			return websocket.NetConn(ctx, ws, websocket.MessageBinary), nil
		}
	}
	return nil, errors.New("no reachable node session")
}
func (p *nodePlane) serveOnline(w http.ResponseWriter, r *http.Request, from string) {
	if r.URL.Path == control.InternalPrefix+"presence" {
		if r.Method != "POST" {
			http.Error(w, "method not allowed", 405)
			return
		}
		var b presenceBatch
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if err := p.acceptPresence(from, b); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
		return
	}
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r = r.WithContext(ctx)
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				peer, ok := p.channel.Peer(from)
				if !ok || !p.cached() || (!peer.Has("coordinator") && !(peer.Has("gateway") && r.URL.Path == control.InternalPrefix+"stream")) {
					cancel()
					return
				}
			}
		}
	}()
	var node EnrolledNode
	for _, n := range p.store.snapshot().Nodes {
		if n.ID == r.URL.Query().Get("node") {
			node = n
			break
		}
	}
	if node.ID == "" {
		httpx.Error(w, 403, errors.New("unknown node"))
		return
	}
	if r.URL.Path == control.InternalPrefix+"peer" {
		request := r.Clone(context.WithValue(r.Context(), forwardedPeerKey{}, true))
		request.Header.Set("Authorization", "Bearer "+node.Token)
		request.Header.Set("X-Node-ID", node.ID)
		request.SetPathValue("id", r.URL.Query().Get("rule"))
		p.gateway.connectPeer(w, request)
		return
	}
	stream, err := p.gateway.dialLocalNodeStream(r.Context(), node.ID)
	if err != nil {
		httpx.Error(w, 503, err)
		return
	}
	defer stream.Close()
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)
	conn := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
	defer conn.Close()
	done := make(chan struct{})
	go func() { defer close(done); io.Copy(stream, conn); stream.Close() }()
	io.Copy(conn, stream)
	conn.Close()
	stream.Close()
	<-done
}
