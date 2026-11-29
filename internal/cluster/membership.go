package cluster

import (
	"strconv"
	"strings"

	"github.com/hashicorp/raft"
)

type appliedMembership struct {
	Index         uint64
	Configuration raft.Configuration
}

// ConfigurationStore receives committed configuration entries on the FSM
// apply path. It does not change the legacy application snapshot encoding.
func (f *clusterFSM) StoreConfiguration(index uint64, configuration raft.Configuration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appliedMembers = &appliedMembership{Index: index, Configuration: configuration.Clone()}
	if index > f.appliedLog {
		f.appliedLog = index
	}
}

func (n *Node) appliedConfiguration() (*appliedMembership, error) {
	n.fsm.mu.RLock()
	defer n.fsm.mu.RUnlock()
	if current := n.fsm.appliedMembers; current != nil {
		return &appliedMembership{Index: current.Index, Configuration: current.Configuration.Clone()}, nil
	}
	// On restart a snapshot can precede every retained configuration log entry.
	// Recover the metadata for the snapshot actually restored by Raft, not just
	// the newest snapshot file (which may have failed integrity validation).
	index, err := strconv.ParseUint(n.raft.Stats()["last_snapshot_index"], 10, 64)
	if err != nil || index == 0 {
		return nil, err
	}
	snapshots, err := n.snapshots.List()
	if err != nil {
		return nil, err
	}
	for _, meta := range snapshots {
		if meta.Index == index && meta.ConfigurationIndex > 0 {
			return &appliedMembership{Index: meta.ConfigurationIndex, Configuration: meta.Configuration.Clone()}, nil
		}
	}
	return nil, nil
}

func sameMembers(members []Member, configuration raft.Configuration) bool {
	if len(members) != len(configuration.Servers) {
		return false
	}
	for _, m := range members {
		found := false
		for _, server := range configuration.Servers {
			if string(server.ID) == m.ID && string(server.Address) == m.ID && strings.ToLower(server.Suffrage.String()) == m.Suffrage {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Member describes the actual consensus configuration, not the static seed list.
// Leadership eligibility is a configured preference, not a network role.
type Member struct {
	Peer
	LeadershipEligible bool `json:"leadership_eligible"`
}

// Members returns the latest Raft configuration and the library's index hint.
// HashiCorp Raft v1.7.3 leaves that hint at zero. It is not an applied/committed
// index and must never be used to confirm a membership operation.
func (n *Node) Members() ([]Member, uint64, error) {
	future := n.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return nil, 0, err
	}
	members := []Member{}
	for _, server := range future.Configuration().Servers {
		peer, _ := n.transport.peer(string(server.ID))
		peer.ID = string(server.ID)
		peer.Suffrage = strings.ToLower(server.Suffrage.String())
		members = append(members, Member{Peer: peer, LeadershipEligible: server.Suffrage == raft.Voter && n.preferred(peer.ID)})
	}
	return members, future.Index(), nil
}

func (n *Node) preferred(id string) bool {
	if len(n.config.LeaderPreference) == 0 {
		return true
	}
	for _, preferred := range n.config.LeaderPreference {
		if preferred == id {
			return true
		}
	}
	return false
}
