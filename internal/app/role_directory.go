package app

import (
	"errors"
	"net/http"

	"stunturn/internal/control"
	"stunturn/internal/httpx"
)

func (g *Gateway) roleAllowed(role string) bool {
	if !g.roles.Has(role) {
		return false
	}
	if g.plane == nil || !g.plane.active || g.plane.config.Mode == "local" {
		return true
	}
	for _, peer := range g.plane.peers() {
		if peer.ID == g.plane.config.ID {
			return peer.Has(role)
		}
	}
	return false
}

// Entry-only roles receive the identities needed by their published routes,
// never enrollment codes, DNS metadata, or member operation history.
func entryPolicy(d DiskState, peer control.Peer) DiskState {
	out := DiskState{Revision: d.Revision, ControlPeers: d.ControlPeers}
	ids := map[string]bool{}
	if peer.Has("gateway") {
		out.Rules = d.Rules
		for _, r := range d.Rules {
			for _, b := range r.Backends {
				ids[b.NodeID] = true
			}
		}
	}
	if peer.Has("relay") {
		out.PeerRules = d.PeerRules
		out.Resources = d.Resources
		if d.Resources != nil {
			for _, g := range d.Resources.Grants {
				ids[g.Provider] = true
				ids[g.Consumer] = true
			}
		}
		for _, r := range d.PeerRules {
			ids[r.Provider] = true
			ids[r.Consumer] = true
		}
	}
	for _, n := range d.Nodes {
		if ids[n.ID] {
			out.Nodes = append(out.Nodes, n)
		}
	}
	return out
}
func (g *Gateway) roleDirectory(w http.ResponseWriter, r *http.Request) {
	if g.plane == nil || !g.plane.active {
		httpx.Error(w, 409, errors.New("schema v2 required"))
		return
	}
	p := g.plane
	if r.Method == "GET" {
		httpx.Reply(w, 200, p.peers())
		return
	}
	var peer control.Peer
	if err := httpx.Decode(w, r, &peer); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if peer.Has("controller") {
		httpx.Error(w, 400, errors.New("controller trust must use member admission"))
		return
	}
	self := false
	for _, known := range p.peers() {
		self = self || known.ID == p.config.ID
	}
	if !self {
		httpx.Error(w, 409, errors.New("configure this controller's pinned endpoint before authorizing remote roles"))
		return
	}
	if err := control.ValidatePeers([]control.Peer{peer}); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	err := p.store.update(func(d *DiskState) error {
		peers := d.ControlPeers
		if peers == nil {
			peers = append([]control.Peer(nil), p.config.Peers...)
		}
		for i, prior := range peers {
			if prior.ID == peer.ID {
				if prior.Has("controller") || prior.PublicKey != peer.PublicKey {
					return errors.New("cannot replace a controller or reuse another identity")
				}
				peers[i] = peer
				d.ControlPeers = peers
				return nil
			}
		}
		d.ControlPeers = append(peers, peer)
		audit(d, "role.authorize", peer.ID)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, peer)
}
