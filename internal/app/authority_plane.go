package app

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"stunturn/internal/authorization"
	"stunturn/internal/cluster"
	"stunturn/internal/control"
	"stunturn/internal/discovery"
	"stunturn/internal/httpx"
	"stunturn/internal/storage"
)

type PlaneConfig struct {
	LegacyCertificateOwner string         `json:"legacy_certificate_owner,omitempty"`
	ID                     string         `json:"id"`
	Network                string         `json:"network"`
	Mode                   string         `json:"mode"` // local, raft, remote
	Peers                  []control.Peer `json:"peers"`
	CacheSeconds           int            `json:"cache_seconds,omitempty"`
}

type authorityBackend struct {
	node  *cluster.Node
	plane *nodePlane
}

func (b *authorityBackend) Prepare() error {
	if b.plane != nil && b.plane.active {
		return b.plane.prepare()
	}
	if b.node == nil {
		return errors.New("authority unavailable")
	}
	return b.node.Prepare()
}
func (b *authorityBackend) Commit(raw []byte) error {
	if b.plane != nil && b.plane.active {
		return b.plane.commit(raw)
	}
	if b.node == nil {
		return errors.New("authority unavailable")
	}
	return b.node.Commit(raw)
}

type authorityView struct {
	State     DiskState `json:"state"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Versioned compare-and-swap command. Business validation is shared with the
// standalone transaction path; a coordinator cannot overwrite a newer policy.
type authorityTransaction struct {
	Schema   int       `json:"schema"`
	Kind     string    `json:"kind"`
	ID       string    `json:"request_id"`
	Expected uint64    `json:"expected_revision"`
	State    DiskState `json:"state"`
}

type nodePlane struct {
	config       PlaneConfig
	active       bool
	channel      *control.Channel
	store        *StateStore
	cluster      *cluster.Node
	gateway      *Gateway
	lease        authorization.Lease
	mu           sync.Mutex
	target       string
	refreshMu    sync.Mutex
	presenceMu   sync.Mutex
	boot         time.Time
	sequence     uint64
	directory    *discovery.Directory[peerReport]
	membershipMu sync.Mutex
}

func newNodePlane(config PlaneConfig, key ed25519.PrivateKey, store *StateStore, node *cluster.Node, gateway *Gateway, active bool) (*nodePlane, error) {
	if resources := store.authority.Snapshot().Resources; resources != nil && resources.Network != config.Network {
		return nil, errors.New("resource store belongs to another network")
	}
	if config.CacheSeconds == 0 {
		config.CacheSeconds = 120
	}
	if config.CacheSeconds < 15 || config.CacheSeconds > 600 {
		return nil, errors.New("authorization cache must be 15–600 seconds")
	}
	if config.Mode != "local" && config.Mode != "raft" && config.Mode != "remote" {
		return nil, errors.New("invalid authority mode")
	}
	if (config.Mode == "raft") != (node != nil) {
		return nil, errors.New("authority mode and consensus configuration disagree")
	}
	p := &nodePlane{config: config, active: active, store: store, cluster: node, gateway: gateway, boot: time.Now(), directory: discovery.New[peerReport](20 * time.Second)}
	channel, err := control.NewChannel(config.ID, config.Network, key, func() []control.Peer { return p.peers() })
	if err != nil {
		return nil, err
	}
	if active {
		if err := store.splitExecution(); err != nil {
			return nil, err
		}
		if err := store.executionOwner(config.ID, config.LegacyCertificateOwner); err != nil {
			return nil, err
		}
	}
	p.channel = channel
	if node != nil {
		channel.DialPeer = node.DialControl
		channel.UsePeerTransport = func(id string) bool { _, ok := node.Peer(id); return ok && p.replicating() }
	}
	if store.backend == nil && (config.Mode == "remote" || config.Mode == "local") {
		store.backend = &authorityBackend{}
		if err := store.authority.Bind(store.backend); err != nil {
			return nil, err
		}
	}
	if store.backend != nil {
		store.backend.plane = p
	}
	return p, nil
}

func (p *nodePlane) peers() []control.Peer {
	if peers := p.store.authority.Snapshot().ControlPeers; peers != nil {
		return peers
	}
	return append([]control.Peer(nil), p.config.Peers...)
}
func (p *nodePlane) ttl() time.Duration { return time.Duration(p.config.CacheSeconds) * time.Second }
func (p *nodePlane) cached() bool       { return p.config.Mode == "local" || p.lease.Valid(time.Now()) }
func (p *nodePlane) until() time.Time {
	if p.config.Mode == "local" {
		return time.Now().Add(p.ttl())
	}
	return p.lease.Until()
}

func (p *nodePlane) authoritative() error {
	if p.config.Mode == "local" {
		return nil
	}
	if p.cluster == nil {
		return errors.New("not an authority controller")
	}
	return p.cluster.Prepare()
}

func (p *nodePlane) localView() (authorityView, error) {
	if err := p.authoritative(); err != nil {
		return authorityView{}, err
	}
	now := time.Now()
	return authorityView{State: p.store.authority.Snapshot(), IssuedAt: now, ExpiresAt: now.Add(p.ttl())}, nil
}

func (p *nodePlane) controllers() []control.Peer {
	peers := []control.Peer{}
	p.mu.Lock()
	target := p.target
	p.mu.Unlock()
	if p.cluster != nil && p.cluster.LeaderID() != "" {
		target = p.cluster.LeaderID()
	}
	for _, peer := range p.peers() {
		if peer.ID != p.config.ID && peer.Has("controller") {
			peers = append(peers, peer)
		}
	}
	sort.SliceStable(peers, func(i, j int) bool { return peers[i].ID == target && peers[j].ID != target })
	return peers
}

func (p *nodePlane) install(view authorityView) error {
	if view.State.Resources != nil && view.State.Resources.Network != p.config.Network {
		return errors.New("authority resource network mismatch")
	}
	now := time.Now()
	if (p.cluster == nil && p.config.Mode == "remote") || (p.cluster != nil && !p.replicating()) {
		if view.State.Revision < p.store.authority.Snapshot().Revision {
			return errors.New("stale authority snapshot")
		}
		// Validate the lease before publishing its policy.
		var check authorization.Lease
		if err := check.Confirm(view.State.Revision, view.IssuedAt, view.ExpiresAt, now, p.ttl()); err != nil {
			return err
		}
		if err := p.store.replaceView(view.State); err != nil {
			return err
		}
	} else if p.cluster != nil {
		// A voting replica applies through its own FSM, never by copying over the
		// Raft state machine behind its applied index.
		deadline := time.Now().Add(3 * time.Second)
		for p.store.authority.Snapshot().Revision < view.State.Revision {
			if time.Now().After(deadline) {
				return errors.New("authority replica is catching up")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	return p.lease.Confirm(view.State.Revision, view.IssuedAt, view.ExpiresAt, now, p.ttl())
}

func (p *nodePlane) refresh(ctx context.Context) error {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	if view, err := p.localView(); err == nil {
		return p.install(view)
	}
	var last error = errors.New("no writable controller")
	for _, peer := range p.controllers() {
		request, cancel := context.WithTimeout(ctx, 2*time.Second)
		resp, err := p.channel.Request(request, peer.ID, "GET", control.InternalPrefix+"authority", nil)
		if err == nil {
			var view authorityView
			if resp.StatusCode != 200 {
				err = fmt.Errorf("controller returned %d", resp.StatusCode)
			} else {
				err = json.NewDecoder(io.LimitReader(resp.Body, control.MaxMessage)).Decode(&view)
			}
			resp.Body.Close()
			if err == nil {
				err = p.install(view)
			}
		}
		cancel()
		if err == nil {
			p.mu.Lock()
			p.target = peer.ID
			p.mu.Unlock()
			return nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return last
}

func (p *nodePlane) prepare() error {
	if err := p.authoritative(); err == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return p.refresh(ctx)
}

func (p *nodePlane) commit(raw []byte) error {
	var next DiskState
	if err := json.Unmarshal(raw, &next); err != nil {
		return err
	}
	if next.Resources != nil && next.Resources.Network != p.config.Network {
		return errors.New("authority resource network mismatch")
	}
	previousResources := p.store.authority.Snapshot().Resources
	if next.Resources != nil && (previousResources == nil || next.Resources.Schema > previousResources.Schema) && p.authoritative() == nil {
		// Commit already owns the store transaction lock. Never wait here for
		// a membership operation which may itself be waiting for that lock.
		if !p.membershipMu.TryLock() {
			return errors.New("membership change busy; retry resource activation")
		}
		defer p.membershipMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if err := p.resourceReadersReady(ctx, next.Resources.Schema); err != nil {
			return err
		}
		if err := storage.WriteJSON(p.store.path+".pre-resources.json", p.store.authority.Snapshot()); err != nil {
			return err
		}
	}

	if p.config.Mode == "local" {
		return p.store.authority.Replace(raw)
	}
	if p.cluster != nil && p.cluster.Quorum() == nil {
		return p.cluster.Commit(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if next.Revision == 0 || len(next.Requests) == 0 {
		return errors.New("missing transaction receipt")
	}
	command := authorityTransaction{Schema: 1, Kind: "replace-authority", ID: next.Requests[len(next.Requests)-1].ID, Expected: next.Revision - 1, State: next}
	body, err := json.Marshal(command)
	if err != nil {
		return err
	}
	for _, peer := range p.controllers() {
		resp, err := p.channel.Request(ctx, peer.ID, "POST", control.InternalPrefix+"authority", body)
		if err != nil {
			continue
		}
		var view authorityView
		if resp.StatusCode != 200 {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == 409 {
				return errors.New("authority changed; refresh and retry")
			}
			continue
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, control.MaxMessage)).Decode(&view)
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("commit result unknown: %w", err)
		}
		if err = p.install(view); err != nil {
			return fmt.Errorf("committed; local view pending: %w", err)
		}
		return nil
	}
	return errors.New("authority commit result unknown; query request status before retrying")
}

var errAlreadyApplied = errors.New("request already applied")

func (p *nodePlane) submit(next DiskState) error {
	if err := p.authoritative(); err != nil {
		return err
	}
	if next.Revision == 0 || len(next.Requests) == 0 {
		return errors.New("missing authority revision or request ID")
	}
	receipt := next.Requests[len(next.Requests)-1]
	hash, err := authorityHash(next)
	if err != nil || len(receipt.ID) != 48 || receipt.Hash != hash || receipt.Revision != next.Revision {
		return errors.New("invalid authority transaction")
	}
	err = p.store.authority.Update(func(current *DiskState) error {
		for _, prior := range current.Requests {
			if prior.ID == receipt.ID {
				if prior.Hash != receipt.Hash {
					return errors.New("request ID reused with different content")
				}
				return errAlreadyApplied
			}
		}
		if err := resourceTransition(current.Resources, next.Resources); err != nil {
			return err
		}
		if current.Revision+1 != next.Revision {
			return errors.New("authority revision conflict")
		}
		receipts := append(append([]authorityReceipt(nil), current.Requests...), receipt)
		if len(receipts) > 256 {
			receipts = receipts[len(receipts)-256:]
		}
		*current = next
		current.Requests = receipts
		return nil
	})
	if errors.Is(err, errAlreadyApplied) {
		return nil
	}
	return err
}

func (p *nodePlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, err := p.channel.Authenticate(r)
	if err != nil {
		httpx.Error(w, 401, err)
		return
	}
	if !peer.Has("controller") && !peer.Has("coordinator") && !peer.Has("gateway") && !peer.Has("relay") {
		httpx.Error(w, 403, errors.New("control role required"))
		return
	}
	switch r.URL.Path {
	case control.InternalPrefix + "presence", control.InternalPrefix + "peer", control.InternalPrefix + "stream":
		allowed := peer.Has("coordinator") || (peer.Has("gateway") && r.URL.Path == control.InternalPrefix+"stream")
		if !allowed || !p.active || p.gateway == nil || !p.cached() {
			httpx.Error(w, 403, errors.New("online coordination not authorized"))
			return
		}
		p.serveOnline(w, r, peer.ID)
	case control.InternalPrefix + "ping":
		applied := uint64(0)
		if p.cluster != nil {
			applied = p.cluster.AppliedIndex()
		}
		httpx.Reply(w, 200, map[string]any{"id": p.config.ID, "active": p.active, "applied_index": applied, "resource_version": resourceVersion})
	case control.InternalPrefix + "membership":
		if !peer.Has("controller") {
			httpx.Error(w, 403, errors.New("controller role required"))
			return
		}
		p.membershipHTTP(w, r)
	case control.InternalPrefix + "transfer":
		if (!peer.Has("controller") && !peer.Has("coordinator")) || r.Method != "POST" || p.cluster == nil {
			httpx.Error(w, 403, errors.New("controller transfer not authorized"))
			return
		}
		var input struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if err := p.authoritative(); err != nil {
			httpx.Error(w, 503, err)
			return
		}
		if err := p.cluster.Transfer(input.ID); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
	case control.InternalPrefix + "authority":
		if r.Method == "POST" {
			if !peer.Has("controller") && !peer.Has("coordinator") {
				httpx.Error(w, 403, errors.New("authority mutation role required"))
				return
			}
			if err := p.authoritative(); err != nil {
				httpx.Error(w, 503, err)
				return
			}
			var command authorityTransaction
			if err := json.NewDecoder(r.Body).Decode(&command); err != nil {
				httpx.Error(w, 400, err)
				return
			}
			next := command.State
			if command.Schema != 1 || command.Kind != "replace-authority" || next.Revision == 0 || command.Expected != next.Revision-1 || len(next.Requests) == 0 || command.ID != next.Requests[len(next.Requests)-1].ID {
				httpx.Error(w, 400, errors.New("invalid authority command"))
				return
			}
			if !peer.Has("controller") {
				current := p.store.authority.Snapshot()
				before, _ := json.Marshal([]any{current.MemberTrust, current.ControlPeers, current.MembershipOperations})
				after, _ := json.Marshal([]any{next.MemberTrust, next.ControlPeers, next.MembershipOperations})
				if string(before) != string(after) {
					httpx.Error(w, 403, errors.New("controller required for role or membership changes"))
					return
				}
			}
			if err := p.submit(next); err != nil {
				httpx.Error(w, 409, err)
				return
			}
		} else if r.Method != "GET" {
			http.Error(w, "method not allowed", 405)
			return
		}
		view, err := p.localView()
		if err != nil {
			httpx.Error(w, 503, err)
			return
		}
		if !peer.Has("controller") && !peer.Has("coordinator") {
			view.State = entryPolicy(view.State, peer)
		}
		httpx.Reply(w, 200, view)
	default:
		http.NotFound(w, r)
	}
}

func (p *nodePlane) run(ctx context.Context) {
	if p.active && p.gateway != nil {
		go p.runOnline(ctx)
	}
	if p.cluster != nil {
		server := httpx.Server("", p)
		listener := p.cluster.ControlListener()
		stop := context.AfterFunc(ctx, func() { server.Close(); listener.Close() })
		defer stop()
		go server.Serve(listener)
		defer server.Close()
		defer listener.Close()
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		request, cancel := context.WithTimeout(ctx, 8*time.Second)
		_ = p.refresh(request)
		cancel()
		if p.active && p.config.LegacyCertificateOwner != "" && p.authoritative() == nil {
			_ = p.assignLegacyOwners()
		}
		if p.active && len(p.config.Peers) > 0 && p.store.authority.Snapshot().ControlPeers == nil && p.authoritative() == nil {
			_ = p.store.update(func(d *DiskState) error {
				if d.ControlPeers == nil {
					d.ControlPeers = append([]control.Peer(nil), p.config.Peers...)
				}
				return nil
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *nodePlane) replicating() bool {
	if p.cluster == nil {
		return false
	}
	members, _, err := p.cluster.Members()
	if err != nil || len(members) == 0 {
		return true
	}
	for _, m := range members {
		if m.ID == p.config.ID {
			return true
		}
	}
	return false
}
