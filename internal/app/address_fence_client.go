package app

import (
	"context"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/platform/netdomain"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
)

func ruleUsesAddress(p PeerRule, ref model.ResourceRef) bool {
	for _, s := range []*model.SourcePolicy{p.Sources, p.Targets} {
		if s != nil {
			for _, a := range s.Allocations {
				if a.Ref == ref {
					return true
				}
			}
		}
	}
	for _, s := range []*model.FrameSourcePolicy{p.FrameSources, p.FrameTargets} {
		if s != nil {
			for _, source := range s.Sources {
				for _, a := range source.IPs.Allocations {
					if a.Ref == ref {
						return true
					}
				}
			}
		}
	}
	return false
}

// Called by the peer reconciliation loop only after obsolete workers have been
// cancelled and joined. Reports merely carry proof; they do not commit Raft.
// Conservative first policy: no network-manager transactions for this network
// may remain. Unknown/missing helpers never count as an empty network.
func (m *ClientManager) refreshAddressFences(parent context.Context, workers map[string]*peerWorker) {
	var candidates []addressFenceAck
	identity := m.snapshot()
	m.bindings.mu.Lock()
	if m.bindings.view != nil && m.bindings.denialError == nil && m.bindings.lease.Valid(time.Now()) {
		for _, v := range m.bindings.view.AddressReleases {
			if v.State != "draining" || !m.bindings.denials[resourceDenial{"address", v.Allocation}] {
				continue
			}
			for _, p := range v.Participants {
				if p.Node == identity.NodeID {
					candidates = append(candidates, addressFenceAck{v.Allocation, v.Challenge, p.Identity})
				}
			}
		}
	}
	m.bindings.mu.Unlock()
	var ready []addressFenceAck
	if len(candidates) > 0 {
		ctx, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		clean := m.addressFenceNetworkClean(ctx, candidates[0].Allocation.Network)
		if clean {
			for _, candidate := range candidates {
				busy := false
				for _, w := range workers {
					if ruleUsesAddress(w.rule, candidate.Allocation) {
						busy = true
						break
					}
				}
				if !busy {
					ready = append(ready, candidate)
				}
			}
		}
	}
	m.peering.mu.Lock()
	m.peering.addressFences = ready
	m.peering.mu.Unlock()
}
func (m *ClientManager) addressFenceNetworkClean(ctx context.Context, networkID string) bool {
	if m.config.NetworkSocket == "" {
		return false
	}
	var host struct {
		Transactions []network.Status `json:"transactions"`
	}
	if m.meshHelper(ctx, "status", nil, &host) != nil {
		return false
	}
	for _, s := range host.Transactions {
		if s.Owner.Network == networkID {
			return false
		}
	}
	// Enumerate the manager's durable pins, including orphaned runtime configs;
	// checking just the app's current list could miss a restarted transaction.
	var domains struct {
		Available bool `json:"available"`
		Domains   []struct {
			Reference netns.Ref `json:"reference"`
			Phase     string    `json:"phase"`
			Error     string    `json:"error"`
		} `json:"domains"`
	}
	if netdomain.Manage(ctx, m.config.NetworkSocket, "list", nil, &domains) != nil || !domains.Available {
		return false
	}
	for _, d := range domains.Domains {
		if d.Reference.Scope.Network != networkID {
			continue
		}
		if d.Error != "" || d.Phase != "live" {
			return false
		}
		var status struct {
			Transactions []network.Status `json:"transactions"`
		}
		client := netdomain.Client{Socket: m.config.NetworkSocket, Reference: d.Reference, ViaManager: true}
		if client.Call(ctx, "status", nil, &status) != nil || len(status.Transactions) > 0 {
			return false
		}
	}
	return true
}
