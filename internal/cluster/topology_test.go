package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"stunturn/internal/control"
)

type authorityState struct{ store *control.Store[[]string] }

func (s *authorityState) Snapshot() ([]byte, error) { return json.Marshal(s.store.Snapshot()) }
func (s *authorityState) Replace(raw []byte) error  { return s.store.Replace(raw) }
func (s *authorityState) Seed() error               { return s.store.Update(func(*[]string) error { return nil }) }

type topology struct {
	nodes  []*Node
	stores []*authorityState
	closed []bool
}

func launchTopology(t *testing.T, voters, nonvoters int, unreachable int) *topology {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	num := voters + nonvoters
	fixture := &topology{nodes: make([]*Node, num), stores: make([]*authorityState, num), closed: make([]bool, num)}
	keys := make([]ed25519.PrivateKey, num)
	handlers := make([]atomic.Pointer[Node], num)
	peers := make([]Peer, num)
	for i := range peers {
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
		index := i
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := handlers[index].Load()
			if n == nil {
				http.Error(w, "starting", 503)
				return
			}
			n.ServeHTTP(w, r)
		}))
		t.Cleanup(server.Close)
		sum := sha256.Sum256(server.Certificate().Raw)
		peers[i] = Peer{ID: fmt.Sprintf("node-%d", i), URL: server.URL, Pin: hex.EncodeToString(sum[:]), PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if i >= voters {
			peers[i].Suffrage = "nonvoter"
		}
		if i == unreachable {
			peers[i].URL = "https://127.0.0.1:1"
		}
	}
	t.Cleanup(func() {
		cancel()
		for i, n := range fixture.nodes {
			if n != nil && !fixture.closed[i] {
				n.Close()
			}
		}
	})
	for i := range peers {
		dir := t.TempDir()
		store, err := control.New(filepath.Join(dir, "authority.json"), []string{})
		if err != nil {
			t.Fatal(err)
		}
		state := &authorityState{store: store}
		n, err := New(ctx, Config{ID: peers[i].ID, Network: "topology-test-network", Directory: dir, Bootstrap: i == 0, Peers: peers}, keys[i], state)
		if err != nil {
			t.Fatal(err)
		}
		fixture.nodes[i] = n
		fixture.stores[i] = state
		if err = store.Bind(n); err != nil {
			t.Fatal(err)
		}
		handlers[i].Store(n)
		go n.Run(ctx, nil)
	}
	return fixture
}

func topologyAwait(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("topology condition did not converge")
}
func (f *topology) leader(t *testing.T) int {
	t.Helper()
	leader := -1
	topologyAwait(t, func() bool {
		for i, n := range f.nodes {
			if !f.closed[i] && n.Quorum() == nil {
				leader = i
				return true
			}
		}
		return false
	})
	return leader
}
func (f *topology) stop(i int) { f.nodes[i].Close(); f.closed[i] = true }
func (f *topology) append(t *testing.T, value string) {
	t.Helper()
	leader := f.leader(t)
	if err := f.stores[leader].store.Update(func(values *[]string) error { *values = append(*values, value); return nil }); err != nil {
		t.Fatal(err)
	}
	expected := len(f.stores[leader].store.Snapshot())
	topologyAwait(t, func() bool {
		for i, s := range f.stores {
			if !f.closed[i] && len(s.store.Snapshot()) != expected {
				return false
			}
		}
		return true
	})
}

func TestControllerTopologiesWithoutConsoleRole(t *testing.T) {
	for _, voters := range []int{1, 3, 5} {
		t.Run(fmt.Sprintf("%d-voters", voters), func(t *testing.T) {
			f := launchTopology(t, voters, 0, -1)
			f.append(t, "initial")
			// Stop up to the supported failure count, including each current leader.
			for lost := 0; lost < voters/2; lost++ {
				f.stop(f.leader(t))
				f.append(t, fmt.Sprintf("after-%d", lost))
			}
			if voters == 1 {
				return
			}
			f.stop(f.leader(t))
			topologyAwait(t, func() bool {
				for i, n := range f.nodes {
					if !f.closed[i] && n.Quorum() == nil {
						return false
					}
				}
				return true
			})
			for i, s := range f.stores {
				if f.closed[i] {
					continue
				}
				before := len(s.store.Snapshot())
				if err := s.store.Update(func(values *[]string) error { *values = append(*values, "forbidden"); return nil }); err == nil {
					t.Fatal("minority accepted authority write")
				}
				if len(s.store.Snapshot()) != before {
					t.Fatal("minority mutated state")
				}
				if _, err := s.store.Read(control.Cached); err != nil {
					t.Fatal("cached read stopped with consensus", err)
				}
				if _, err := s.store.Read(control.Linearizable); err == nil {
					t.Fatal("minority served linearizable read")
				}
			}
		})
	}
}

func TestEverySupportedVotingFailureCombination(t *testing.T) {
	for _, outbound := range []int{-1, 2} {
		for victim := 0; victim < 3; victim++ {
			t.Run(fmt.Sprintf("three/outbound-%d/fail-%d", outbound, victim), func(t *testing.T) {
				f := launchTopology(t, 3, 0, outbound)
				f.append(t, "before")
				f.stop(victim)
				f.append(t, "after")
			})
		}
	}
	for first := 0; first < 5; first++ {
		for second := first + 1; second < 5; second++ {
			t.Run(fmt.Sprintf("five/fail-%d-%d", first, second), func(t *testing.T) {
				f := launchTopology(t, 5, 0, -1)
				f.append(t, "before")
				f.stop(first)
				f.stop(second)
				f.append(t, "after")
			})
		}
	}
}

func TestNonvoterDoesNotCountTowardsQuorum(t *testing.T) {
	f := launchTopology(t, 3, 1, -1)
	f.append(t, "replicated-to-nonvoter")
	leader := f.leader(t)
	status := f.nodes[leader].Status()
	if status["voter_count"] != 3 || status["quorum_size"] != 2 || status["configuration_committed"] != true {
		t.Fatalf("incorrect quorum view: %+v", status)
	}
	for _, id := range status["connected_voters"].([]string) {
		if id == "node-3" {
			t.Fatal("nonvoter counted as connected voter")
		}
	}
	found := false
	for _, m := range status["members"].([]Member) {
		if m.ID == "node-3" {
			found = true
			if m.Suffrage != "nonvoter" || m.LeadershipEligible {
				t.Fatal("nonvoter has leadership eligibility")
			}
		}
	}
	if !found {
		t.Fatal("nonvoter missing from membership")
	}
	if err := f.nodes[f.leader(t)].Transfer("node-3"); err == nil {
		t.Fatal("transferred leadership to nonvoter")
	}
	f.stop(f.leader(t))
	f.append(t, "remaining-majority")
	f.stop(f.leader(t))
	topologyAwait(t, func() bool {
		for i, n := range f.nodes {
			if !f.closed[i] && n.Quorum() == nil {
				return false
			}
		}
		return true
	})
	if err := f.stores[3].store.Update(func(*[]string) error { return nil }); err == nil {
		t.Fatal("nonvoter became writable")
	}
}

func TestTransferToControllerWithoutConsole(t *testing.T) {
	f := launchTopology(t, 3, 0, -1)
	f.append(t, "before-transfer")
	leader := f.leader(t)
	target := (leader + 1) % 3
	if err := f.nodes[leader].Transfer(fmt.Sprintf("node-%d", target)); err != nil {
		t.Fatal(err)
	}
	topologyAwait(t, func() bool { return f.nodes[target].Quorum() == nil })
	f.append(t, "after-transfer")
}

func TestCommittedMembershipSurvivesSnapshotRestart(t *testing.T) {
	f := launchTopology(t, 1, 0, -1)
	f.append(t, "survives-snapshot")
	original := f.nodes[0]
	if err := original.raft.Snapshot().Error(); err != nil {
		t.Fatal(err)
	}
	config := original.Configuration()
	key := append(ed25519.PrivateKey(nil), original.transport.key...)
	f.stop(0)
	store, err := control.New(filepath.Join(config.Directory, "authority.json"), []string{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n, err := New(ctx, config, key, &authorityState{store: store})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	status := n.Status()
	if status["configuration_committed"] != true || status["applied_configuration_index"].(uint64) == 0 {
		t.Fatalf("restored membership unknown: %+v", status)
	}
	if values := store.Snapshot(); len(values) != 1 || values[0] != "survives-snapshot" {
		t.Fatal("application snapshot not restored", values)
	}
}

func TestOutboundOnlyMemberIgnoresIDOrdering(t *testing.T) {
	// node-2 advertises an unreachable inbound endpoint and has the largest ID.
	// It must dial node-0/node-1 itself, even though the old ID rule forbade it.
	f := launchTopology(t, 3, 0, 2)
	f.append(t, "all-synchronized")
	f.stop(0)
	f.append(t, "outbound-path-survived")
}
