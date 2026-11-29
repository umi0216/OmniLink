package cluster

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/hashicorp/raft"
)

// SetPeers changes authenticated transport trust, never voting membership.
// The caller supplies a committed authority registry, including admissions.
func (n *Node) checkedPeers(peers []Peer) (*clusterStreams, error) {
	c := cloneConfig(n.config)
	c.Peers = append([]Peer(nil), peers...)
	c.LeaderPreference = nil
	self := false
	for _, p := range peers {
		if p.ID == c.ID {
			self = true
		}
	}
	if !self {
		for _, p := range n.config.Peers {
			if p.ID == c.ID {
				c.Peers = append(c.Peers, p)
			}
		}
	}
	check, err := newClusterStreams(context.Background(), c, n.transport.key)
	if err != nil {
		return nil, err
	}
	check.Close()
	return check, nil
}
func (n *Node) ValidatePeers(peers []Peer) error { _, err := n.checkedPeers(peers); return err }
func (n *Node) SetPeers(peers []Peer) error {
	check, err := n.checkedPeers(peers)
	if err != nil {
		return err
	}
	n.transport.trustMu.Lock()
	old := n.transport.trusted
	n.transport.trusted = check.trusted
	n.transport.trustMu.Unlock()
	n.transport.mu.Lock()
	defer n.transport.mu.Unlock()
	for id, session := range n.transport.sessions {
		next, ok := check.trusted[id]
		if !ok || next != old[id] {
			session.Close()
		}
	}
	return nil
}
func (n *Node) AppliedIndex() uint64 {
	n.fsm.mu.RLock()
	index := n.fsm.appliedLog
	n.fsm.mu.RUnlock()
	restored, _ := strconv.ParseUint(n.raft.Stats()["last_snapshot_index"], 10, 64)
	if restored > index {
		return restored
	}
	return index
}
func (n *Node) CommitIndex() uint64 { return n.raft.CommitIndex() }
func (n *Node) ConfigurationIndex() (uint64, error) {
	current, err := n.appliedConfiguration()
	if err != nil {
		return 0, err
	}
	if current == nil {
		return 0, errors.New("configuration not applied")
	}
	members, _, err := n.Members()
	if err != nil {
		return 0, err
	}
	if !sameMembers(members, current.Configuration) {
		return 0, errors.New("membership change pending")
	}
	return current.Index, nil
}

// ChangeMember serializes membership proposals and requires an applied index.
// Promotion probes the target's applied log, not just transport connectivity.
func (n *Node) ChangeMember(ctx context.Context, action, id string, expected uint64, applied func(context.Context, string) (uint64, error)) (uint64, error) {
	n.membershipMu.Lock()
	defer n.membershipMu.Unlock()
	if err := n.Prepare(); err != nil {
		return 0, err
	}
	index, err := n.ConfigurationIndex()
	if err != nil {
		return 0, err
	}
	if expected == 0 || index != expected {
		return 0, errors.New("configuration index conflict")
	}
	members, _, err := n.Members()
	if err != nil {
		return 0, err
	}
	var target *Member
	voters := 0
	available := 0
	for i := range members {
		m := &members[i]
		if m.ID == id {
			target = m
		}
		if m.Suffrage == "voter" {
			voters++
			if m.ID == n.config.ID {
				available++
			} else {
				n.transport.mu.Lock()
				s := n.transport.sessions[m.ID]
				if s != nil && !s.IsClosed() {
					available++
				}
				n.transport.mu.Unlock()
			}
		}
	}
	if action == "promote" {
		if target == nil || target.Suffrage != "nonvoter" || applied == nil {
			return 0, errors.New("promotion requires a caught-up nonvoter")
		}
		// Prepare has drained the leader FSM. Raft's CommitIndex can include
		// no-op/barrier logs never delivered to an application FSM; compare the
		// completed state/configuration index, not the library's enqueue index.
		barrier := n.AppliedIndex()
		stable := time.Time{}
		for {
			value, e := applied(ctx, id)
			if e == nil && value >= barrier {
				if stable.IsZero() {
					stable = time.Now()
				}
				if time.Since(stable) >= time.Second {
					break
				}
			} else {
				stable = time.Time{}
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		if available+1 < (voters+1)/2+1 {
			return 0, errors.New("new quorum is not reachable")
		}
	}
	if action == "remove" || action == "demote" {
		if target == nil {
			return 0, errors.New("member not found")
		}
		if id == n.config.ID {
			return 0, errors.New("transfer leadership before removing or demoting this controller")
		}
		if target.Suffrage == "voter" {
			if voters <= 1 {
				return 0, errors.New("cannot remove last voter")
			}
			n.transport.mu.Lock()
			s := n.transport.sessions[id]
			if s != nil && !s.IsClosed() {
				available--
			}
			n.transport.mu.Unlock()
			if available < (voters-1)/2+1 {
				return 0, errors.New("remaining majority is unavailable")
			}
		}
	}
	if err := n.Quorum(); err != nil {
		return 0, err
	}
	var future raft.IndexFuture
	switch action {
	case "add_nonvoter":
		if target != nil {
			return 0, errors.New("member already exists")
		}
		if _, ok := n.Peer(id); !ok {
			return 0, errors.New("member transport identity not admitted")
		}
		future = n.raft.AddNonvoter(raft.ServerID(id), raft.ServerAddress(id), expected, 5*time.Second)
	case "promote":
		future = n.raft.AddVoter(raft.ServerID(id), raft.ServerAddress(id), expected, 5*time.Second)
	case "demote":
		future = n.raft.DemoteVoter(raft.ServerID(id), expected, 5*time.Second)
	case "remove":
		future = n.raft.RemoveServer(raft.ServerID(id), expected, 5*time.Second)
	default:
		return 0, errors.New("unsupported membership action")
	}
	if err := future.Error(); err != nil {
		return future.Index(), fmt.Errorf("membership result requires reconciliation: %w", err)
	}
	for {
		committed, err := n.ConfigurationIndex()
		if err == nil && committed >= future.Index() {
			return committed, nil
		}
		select {
		case <-ctx.Done():
			return future.Index(), ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}
