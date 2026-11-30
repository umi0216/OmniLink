package cluster

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"
)

type Node struct {
	membershipMu sync.Mutex
	config       Config
	transport    *clusterStreams
	raft         *raft.Raft
	network      *raft.NetworkTransport
	disk         *raftboltdb.BoltStore
	store        State
	seed         bool
	fsm          *clusterFSM
	snapshots    raft.SnapshotStore
}
type clusterFSM struct {
	store          State
	mu             sync.RWMutex
	appliedMembers *appliedMembership
	appliedLog     uint64
}

func (f *clusterFSM) Apply(l *raft.Log) interface{} {
	if err := f.store.Replace(l.Data); err != nil {
		return err
	}
	f.mu.Lock()
	if l.Index > f.appliedLog {
		f.appliedLog = l.Index
	}
	f.mu.Unlock()
	return nil
}
func (f *clusterFSM) Snapshot() (raft.FSMSnapshot, error) {
	b, e := f.store.Snapshot()
	return clusterSnapshot(b), e
}
func (f *clusterFSM) Restore(r io.ReadCloser) error {
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, 16<<20))
	if err != nil {
		return err
	}
	if err := f.store.Replace(data); err != nil {
		return err
	}
	// A restore may replace a newer in-memory configuration. The matching Raft
	// snapshot metadata, not the old callback, will supply the recovered view.
	f.mu.Lock()
	f.appliedMembers = nil
	f.appliedLog = 0
	f.mu.Unlock()
	return nil
}

type clusterSnapshot []byte

func (s clusterSnapshot) Persist(sink raft.SnapshotSink) error {
	if _, err := sink.Write(s); err != nil {
		sink.Cancel()
		return err
	}
	return sink.Close()
}
func (s clusterSnapshot) Release() {}
func New(ctx context.Context, c Config, key ed25519.PrivateKey, store State) (*Node, error) {
	if !filepath.IsAbs(c.Directory) {
		return nil, errors.New("cluster directory must be absolute")
	}
	if err := os.MkdirAll(c.Directory, 0700); err != nil {
		return nil, err
	}
	streams, err := newClusterStreams(ctx, c, key)
	if err != nil {
		return nil, err
	}
	logs, err := raftboltdb.NewBoltStore(filepath.Join(c.Directory, "raft.db"))
	if err != nil {
		streams.Close()
		return nil, err
	}
	snapshots, err := raft.NewFileSnapshotStore(c.Directory, 3, io.Discard)
	if err != nil {
		logs.Close()
		streams.Close()
		return nil, err
	}
	hasState, err := raft.HasExistingState(logs, logs, snapshots)
	if err != nil {
		logs.Close()
		streams.Close()
		return nil, err
	}
	network := raft.NewNetworkTransport(streams, 4, 4*time.Second, io.Discard)
	cfg := raft.DefaultConfig()
	cfg.LocalID = raft.ServerID(c.ID)
	cfg.HeartbeatTimeout = 2 * time.Second
	cfg.ElectionTimeout = 2 * time.Second
	cfg.LeaderLeaseTimeout = time.Second
	cfg.SnapshotInterval = 30 * time.Second
	cfg.SnapshotThreshold = 64
	cfg.LogOutput = io.Discard
	fsm := &clusterFSM{store: store}
	r, err := raft.NewRaft(cfg, fsm, logs, logs, snapshots, network)
	if err != nil {
		network.Close()
		logs.Close()
		return nil, err
	}
	n := &Node{config: cloneConfig(c), transport: streams, raft: r, network: network, disk: logs, store: store, seed: !hasState && c.Bootstrap, fsm: fsm, snapshots: snapshots}
	if !hasState && c.Bootstrap {
		config := raft.Configuration{}
		for _, p := range c.Peers {
			suffrage := raft.Voter
			if p.Suffrage == "nonvoter" {
				suffrage = raft.Nonvoter
			}
			config.Servers = append(config.Servers, raft.Server{ID: raft.ServerID(p.ID), Address: raft.ServerAddress(p.ID), Suffrage: suffrage})
		}
		if err := r.BootstrapCluster(config).Error(); err != nil {
			n.Close()
			return nil, err
		}
	}
	return n, nil
}
func (n *Node) Commit(encoded []byte) error {
	if err := n.Quorum(); err != nil {
		return err
	}
	if len(encoded) > 8<<20 {
		return errors.New("cluster state limit exceeded")
	}
	future := n.raft.Apply(encoded, 5*time.Second)
	if err := future.Error(); err != nil {
		return err
	}
	if response := future.Response(); response != nil {
		if err, ok := response.(error); ok {
			return err
		}
	}
	return nil
}
func (n *Node) Quorum() error {
	if n.raft.State() != raft.Leader {
		return errors.New("当前协调节点不是主节点")
	}
	return n.raft.VerifyLeader().Error()
}
func (n *Node) Endpoints() []Endpoint {
	if n.config.Coordinators != nil {
		return append([]Endpoint{}, n.config.Coordinators...)
	}
	out := []Endpoint{}
	for _, p := range n.config.Peers {
		if p.ControlURL != "" {
			out = append(out, Endpoint{p.ControlURL, p.ControlPin})
		}
	}
	return out
}
func (n *Node) Leader() Endpoint {
	_, id := n.raft.LeaderWithID()
	p, _ := n.transport.peer(string(id))
	return Endpoint{p.ControlURL, p.ControlPin}
}
func (n *Node) LeaderID() string { _, id := n.raft.LeaderWithID(); return string(id) }
func (n *Node) Status() map[string]any {
	_, leader := n.raft.LeaderWithID()
	members, _, err := n.Members()
	voters := map[string]bool{}
	for _, m := range members {
		voters[m.ID] = m.Suffrage == "voter"
	}
	n.transport.mu.Lock()
	connected := []string{}
	connectedMembers := []string{}
	for id, s := range n.transport.sessions {
		if !s.IsClosed() {
			if voter, member := voters[id]; member {
				connectedMembers = append(connectedMembers, id)
				if voter {
					connected = append(connected, id)
				}
			}
		}
	}
	n.transport.mu.Unlock()
	sort.Strings(connected)
	sort.Strings(connectedMembers)
	count := 0
	for _, voter := range voters {
		if voter {
			count++
		}
	}
	stats := n.raft.Stats()
	applied, appliedErr := n.appliedConfiguration()
	confirmed := err == nil && appliedErr == nil && applied != nil && sameMembers(members, applied.Configuration)
	var appliedIndex uint64
	if applied != nil {
		appliedIndex = applied.Index
	}
	status := map[string]any{"enabled": true, "id": n.config.ID, "state": n.raft.State().String(), "leader_id": leader, "leader": n.Leader(), "endpoints": n.Endpoints(), "connected_voters": connected, "connected_members": connectedMembers, "members": members, "stats": stats, "voter_count": count, "quorum_size": count/2 + 1, "applied_configuration_index": appliedIndex, "configuration_committed": confirmed}
	if err != nil {
		status["configuration_error"] = err.Error()
	} else if appliedErr != nil {
		status["configuration_error"] = appliedErr.Error()
	}
	status["transport"] = n.transport.diagnosticSnapshot()
	status["state_applied_index"] = n.AppliedIndex()
	return status
}
func (n *Node) Run(ctx context.Context, onLeadershipLost func()) {
	n.transport.start()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	wasLeader := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			isLeader := n.raft.State() == raft.Leader
			if wasLeader && !isLeader && onLeadershipLost != nil {
				onLeadershipLost()
			}
			wasLeader = isLeader
			if !isLeader {
				continue
			}
			if !n.preferred(n.config.ID) {
				for _, id := range n.config.LeaderPreference {
					if n.Transfer(id) == nil {
						break
					}
				}
				continue
			}
			if n.seed {
				if err := n.store.Seed(); err == nil {
					n.seed = false
				}
			}
		}
	}
}
func (n *Node) Close() {
	_ = n.raft.Shutdown().Error()
	n.network.Close()
	n.transport.Close()
	n.disk.Close()
}
func (n *Node) Transfer(id string) error {
	if id == n.config.ID {
		return errors.New("target is already the local node")
	}
	members, _, err := n.Members()
	if err != nil {
		return err
	}
	voter := false
	for _, member := range members {
		if member.ID == id && member.LeadershipEligible {
			voter = true
		}
	}
	if !voter {
		return errors.New("leadership target must be an eligible current voter")
	}
	n.transport.mu.Lock()
	session := n.transport.sessions[id]
	connected := session != nil && !session.IsClosed()
	n.transport.mu.Unlock()
	if !connected {
		return errors.New("leadership target is disconnected")
	}
	return n.raft.LeadershipTransferToServer(raft.ServerID(id), raft.ServerAddress(id)).Error()
}

// State keeps application data serialization and persistence outside consensus.
// Seed must serialize with application writes and propose through Commit.
type State interface {
	Snapshot() ([]byte, error)
	Replace([]byte) error
	Seed() error
}

func (n *Node) Prepare() error {
	if err := n.Quorum(); err != nil {
		return err
	}
	return n.raft.Barrier(5 * time.Second).Error()
}
func (n *Node) Configuration() Config                            { return cloneConfig(n.config) }
func (n *Node) Peer(id string) (Peer, bool)                      { return n.transport.peer(id) }
func (n *Node) ServeHTTP(w http.ResponseWriter, r *http.Request) { n.transport.ServeHTTP(w, r) }
