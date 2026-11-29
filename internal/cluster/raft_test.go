package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClusterQuorumReplicationAndElection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var keys []ed25519.PrivateKey
	var servers []*httptest.Server
	var handlers [3]atomic.Pointer[clusterStreams]
	peers := make([]Peer, 3)
	for i := range peers {
		_, key, _ := ed25519.GenerateKey(nil)
		keys = append(keys, key)
		index := i
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := handlers[index].Load()
			if h == nil {
				http.Error(w, "starting", 503)
				return
			}
			h.ServeHTTP(w, r)
		}))
		defer s.Close()
		servers = append(servers, s)
		sum := sha256.Sum256(s.Certificate().Raw)
		pin := hex.EncodeToString(sum[:])
		peers[i] = Peer{ID: []string{"a", "b", "c"}[i], PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if i < 2 {
			peers[i].URL = s.URL
			peers[i].Pin = pin
			peers[i].ControlURL = s.URL
			peers[i].ControlPin = pin
		}
	}
	clusters := make([]*Node, 3)
	stores := make([]*testState, 3)
	closed := make([]bool, 3)
	defer func() {
		cancel()
		for i, n := range clusters {
			if n != nil && !closed[i] {
				n.Close()
			}
		}
	}()
	for i := range clusters {
		dir := t.TempDir()
		store := &testState{path: filepath.Join(dir, "state.json")}
		stores[i] = store
		n, err := New(ctx, Config{ID: peers[i].ID, Network: "unit-test-network", Directory: dir, Bootstrap: i == 0, Peers: peers, LeaderPreference: []string{"a", "b"}}, keys[i], store)
		if err != nil {
			t.Fatal(err)
		}
		clusters[i] = n
		store.prepare = n.Prepare
		store.commit = n.Commit
		handlers[i].Store(n.transport)
		go n.Run(ctx, nil)
	}
	await := func(check func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if check() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		for _, n := range clusters {
			t.Log(n.Status())
		}
		t.Fatal("cluster condition timed out")
	}
	leader := -1
	await(func() bool {
		for i := 0; i < 2; i++ {
			if clusters[i].Quorum() == nil {
				leader = i
				return true
			}
		}
		return false
	})
	if err := stores[leader].update("replicated"); err != nil {
		t.Fatal(err)
	}
	await(func() bool {
		for _, store := range stores {
			if store.count() != 1 {
				return false
			}
		}
		return true
	})
	old := leader
	clusters[old].Close()
	closed[old] = true
	await(func() bool {
		for i := 0; i < 2; i++ {
			if i != old && clusters[i].Quorum() == nil {
				leader = i
				return true
			}
		}
		return false
	})
	if err := stores[leader].update("after-failover"); err != nil {
		t.Fatal(err)
	}
	await(func() bool { return stores[2].count() == 2 })
	clusters[2].Close()
	closed[2] = true
	await(func() bool { return clusters[leader].Quorum() != nil })
	if err := stores[leader].update("no-quorum"); err == nil {
		t.Fatal("minority accepted write")
	}
	if stores[leader].count() != 2 {
		t.Fatal("minority mutated state")
	}
}

type testState struct {
	mu       sync.Mutex
	proposal sync.Mutex
	path     string
	events   []string
	prepare  func() error
	commit   func([]byte) error
}

func (s *testState) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.events)
}
func (s *testState) Replace(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := json.Unmarshal(raw, &s.events); err != nil {
		return err
	}
	return os.WriteFile(s.path, raw, 0600)
}
func (s *testState) Seed() error { return s.update("") }
func (s *testState) count() int  { s.mu.Lock(); defer s.mu.Unlock(); return len(s.events) }
func (s *testState) update(event string) error {
	s.proposal.Lock()
	defer s.proposal.Unlock()
	if err := s.prepare(); err != nil {
		return err
	}
	raw, _ := s.Snapshot()
	var next []string
	_ = json.Unmarshal(raw, &next)
	if event != "" {
		next = append(next, event)
	}
	raw, _ = json.Marshal(next)
	return s.commit(raw)
}
