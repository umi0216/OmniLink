package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"stunturn/internal/cluster"
	"stunturn/internal/control"
	"stunturn/internal/security"
)

func TestDynamicMemberAdmissionPromotionAndRetryAfterTransfer(t *testing.T) {
	ctx, gs, _, _ := replicatedCoordinators(t)
	leader := func() *nodePlane {
		for _, g := range gs {
			if g.cluster.Quorum() == nil {
				return g.plane
			}
		}
		return nil
	}
	p := leader()
	if p == nil {
		t.Fatal("no leader")
	}
	_, key, _ := ed25519.GenerateKey(nil)
	var node atomic.Pointer[cluster.Node]
	var plane atomic.Pointer[nodePlane]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cluster/transport" {
			if n := node.Load(); n != nil {
				n.ServeHTTP(w, r)
				return
			}
		} else if p := plane.Load(); p != nil {
			p.ServeHTTP(w, r)
			return
		}
		http.Error(w, "starting", 503)
	}))
	defer server.Close()
	sum := sha256.Sum256(server.Certificate().Raw)
	peer := ClusterPeer{ID: "new-controller", URL: server.URL, Pin: hex.EncodeToString(sum[:]), PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), Suffrage: "nonvoter"}
	dir := t.TempDir()
	store, err := openStore(filepath.Join(dir, "authority.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.splitExecution(); err != nil {
		t.Fatal(err)
	}
	peers := append(p.cluster.Configuration().Peers, peer)
	prepared := NodeConfig{RaftMemberID: peer.ID, Cluster: &ClusterConfig{Network: p.config.Network, Directory: filepath.Join(dir, "raft"), Peers: peers, LeaderPreference: []string{}}}
	if _, err = resolveRaftMemberID(&prepared); err != nil {
		t.Fatal(err)
	}
	n, err := newNodeCluster(ctx, *prepared.Cluster, key, store)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	node.Store(n)
	cp := control.Peer{ID: peer.ID, URL: peer.URL, Pin: peer.Pin, PublicKey: peer.PublicKey, Roles: []string{"controller"}}
	np, err := newNodePlane(PlaneConfig{ID: peer.ID, Network: p.config.Network, Mode: "raft", Peers: append(p.peers(), cp), CacheSeconds: 30}, key, store, n, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	plane.Store(np)
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	go n.Run(child, nil)
	go np.run(child)
	index, err := p.cluster.ConfigurationIndex()
	if err != nil {
		t.Fatal(err)
	}
	op, err := p.changeMember(ctx, membershipRequest{ID: security.RandomID(), Action: "admit", Member: peer.ID, Expected: index, Peer: &peer, Roles: []string{"controller"}})
	if err != nil || op.State != "complete" {
		t.Fatal("admission", op, err)
	}
	// A coincidentally duplicated internal ID must not replace its admitted key.
	operationsBefore := len(p.store.snapshot().MembershipOperations)
	_, differentKey, _ := ed25519.GenerateKey(nil)
	conflicting := peer
	conflicting.PublicKey = base64.RawURLEncoding.EncodeToString(differentKey.Public().(ed25519.PublicKey))
	if _, e := p.changeMember(ctx, membershipRequest{ID: security.RandomID(), Action: "admit", Member: peer.ID, Expected: index, Peer: &conflicting, Roles: []string{"controller"}}); e == nil {
		t.Fatal("duplicate ID replaced admitted identity")
	}
	if len(p.store.snapshot().MembershipOperations) != operationsBefore {
		t.Fatal("rejected ID created a blocking operation")
	}
	for _, trusted := range p.store.snapshot().MemberTrust {
		if trusted.ID == peer.ID && trusted.PublicKey != peer.PublicKey {
			t.Fatal("conflict changed trusted key")
		}
	}
	request := membershipRequest{ID: security.RandomID(), Action: "add_nonvoter", Member: peer.ID, Expected: index}
	op, err = p.changeMember(ctx, request)
	if err != nil {
		t.Fatal("add replica", op, err)
	}
	if p.cluster.Status()["voter_count"] != 3 {
		t.Fatal("admission changed voting count")
	}
	request = membershipRequest{ID: security.RandomID(), Action: "promote", Member: peer.ID, Expected: op.Index}
	check, done := context.WithTimeout(ctx, 15*time.Second)
	defer done()
	op, err = p.changeMember(check, request)
	if err != nil {
		t.Fatal("promotion", op, err)
	}
	if p.cluster.Status()["voter_count"] != 4 {
		t.Fatal("promotion not reflected")
	}
	target := "a"
	if p.config.ID == target {
		target = "b"
	}
	if err = p.cluster.Transfer(target); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return leader() != nil && leader().config.ID == target })
	p = leader()
	// A public-facing follower can request a transfer from a controller with
	// no console URL, using the independent authenticated internal channel.
	follower := gs[0].plane
	if follower.config.ID == p.config.ID {
		follower = gs[1].plane
	}
	if err = follower.transfer(ctx, follower.config.ID); err != nil {
		t.Fatal("forwarded transfer", err)
	}
	waitFor(t, func() bool { return leader() != nil && leader().config.ID == follower.config.ID })
	p = leader()
	retried, err := p.changeMember(ctx, request)
	if err != nil || retried.Index != op.Index || retried.State != "complete" {
		t.Fatal("idempotent retry after transfer", retried, err)
	}
	index, err = p.cluster.ConfigurationIndex()
	if err != nil {
		t.Fatal(err)
	}
	op, err = p.changeMember(ctx, membershipRequest{ID: security.RandomID(), Action: "remove", Member: peer.ID, Expected: index})
	if err != nil {
		t.Fatal("remove", op, err)
	}
	if p.cluster.Status()["voter_count"] != 3 {
		t.Fatal("removal not reflected")
	}
	waitFor(t, func() bool {
		for _, g := range gs {
			if _, ok := g.cluster.Peer(peer.ID); ok {
				return false
			}
		}
		return true
	})
	// Removing a voter does not remove independently granted online role trust.
	if _, ok := p.channel.Peer(peer.ID); !ok {
		t.Fatal("member removal revoked unrelated identity trust")
	}
}
