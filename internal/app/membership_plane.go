package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"stunturn/internal/control"
	"stunturn/internal/httpx"
)

type membershipRequest struct {
	ID       string       `json:"request_id"`
	Action   string       `json:"action"`
	Member   string       `json:"member"`
	Expected uint64       `json:"configuration_index"`
	Peer     *ClusterPeer `json:"peer,omitempty"`
	Roles    []string     `json:"roles,omitempty"`
}
type membershipOperation struct {
	Request membershipRequest `json:"request"`
	State   string            `json:"state"`
	Index   uint64            `json:"index"`
	Error   string            `json:"error,omitempty"`
	Updated time.Time         `json:"updated_at"`
}

func (p *nodePlane) memberApplied(ctx context.Context, id string) (uint64, error) {
	resp, err := p.channel.Request(ctx, id, "GET", control.InternalPrefix+"ping", nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, errors.New("member progress unavailable")
	}
	var result struct {
		ResourceVersion int    `json:"resource_version"`
		Applied         uint64 `json:"applied_index"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result)
	if err == nil && p.store.snapshot().Resources != nil && (result.ResourceVersion < p.store.snapshot().Resources.Schema || result.ResourceVersion > resourceVersion) {
		err = errors.New("member does not support resource state")
	}
	return result.Applied, err
}
func (p *nodePlane) membershipHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.active || p.cluster == nil {
		httpx.Error(w, 409, errors.New("Raft controller required"))
		return
	}
	if r.Method == "GET" {
		httpx.Reply(w, 200, p.store.snapshot().MembershipOperations)
		return
	}
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	var request membershipRequest
	if err := httpx.Decode(w, r, &request); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if p.cluster.LeaderID() != p.config.ID {
		body, _ := json.Marshal(request)
		resp, err := p.channel.Request(r.Context(), p.cluster.LeaderID(), "POST", control.InternalPrefix+"membership", body)
		if err != nil {
			httpx.Error(w, 503, err)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, io.LimitReader(resp.Body, control.MaxMessage))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	op, err := p.changeMember(ctx, request)
	if err != nil {
		httpx.Reply(w, 409, map[string]any{"error": err.Error(), "operation": op})
		return
	}
	httpx.Reply(w, 200, op)
}

func (p *nodePlane) changeMember(ctx context.Context, request membershipRequest) (membershipOperation, error) {
	p.membershipMu.Lock()
	defer p.membershipMu.Unlock()
	op := membershipOperation{Request: request, State: "pending", Updated: time.Now()}
	switch request.Action {
	case "admit", "endpoint", "add_nonvoter", "promote", "demote", "remove":
	default:
		return op, errors.New("unsupported membership action")
	}
	if !dnsJobPattern.MatchString(request.ID) || request.Member == "" {
		return op, errors.New("48-character hexadecimal request_id and member required")
	}
	if err := p.authoritative(); err != nil {
		return op, err
	}
	existing := false
	for _, prior := range p.store.snapshot().MembershipOperations {
		if prior.Request.ID == request.ID {
			a, _ := json.Marshal(prior.Request)
			b, _ := json.Marshal(request)
			if string(a) != string(b) {
				return prior, errors.New("request ID reused")
			}
			op = prior
			existing = true
			if prior.State == "complete" {
				return prior, nil
			}
		} else if prior.State == "pending" {
			return prior, errors.New("another member operation is pending; reconcile it first")
		}
	}
	if !existing {
		index, err := p.cluster.ConfigurationIndex()
		if err != nil {
			return op, err
		}
		if request.Expected != index {
			return op, errors.New("configuration index conflict")
		}
		// Reject deterministic admission conflicts before creating a resumable
		// operation. A rejected identity must not block later membership work.
		if request.Action == "admit" || request.Action == "endpoint" {
			preview := p.store.snapshot()
			if err := p.prepareAdmission(&preview, request); err != nil {
				return op, err
			}
		}
		if err := p.store.update(func(d *DiskState) error {
			if len(d.MembershipOperations) >= 256 {
				trimmed := false
				for i, prior := range d.MembershipOperations {
					if prior.State == "complete" {
						d.MembershipOperations = append(d.MembershipOperations[:i], d.MembershipOperations[i+1:]...)
						trimmed = true
						break
					}
				}
				if !trimmed {
					return errors.New("unresolved membership operation history limit reached")
				}
			}
			d.MembershipOperations = append(d.MembershipOperations, op)
			return nil
		}); err != nil {
			return op, err
		}
	}
	var err error
	if request.Action == "admit" || request.Action == "endpoint" {
		err = p.admitMember(request)
		op.Index = request.Expected
	} else {
		// Reconcile after a lost response or leadership change before retrying.
		members, _, e := p.cluster.Members()
		if e != nil {
			return op, e
		}
		found := false
		suffrage := ""
		for _, m := range members {
			if m.ID == request.Member {
				found = true
				suffrage = m.Suffrage
			}
		}
		done := (request.Action == "remove" && !found) || ((request.Action == "add_nonvoter" || request.Action == "demote") && suffrage == "nonvoter") || (request.Action == "promote" && suffrage == "voter")
		if done {
			op.Index, err = p.cluster.ConfigurationIndex()
		} else {
			if p.store.snapshot().Resources != nil && (request.Action == "add_nonvoter" || request.Action == "promote") {
				if e := p.resourcePeerReady(ctx, request.Member, p.store.snapshot().Resources.Schema); e != nil {
					return op, e
				}
			}
			op.Index, err = p.cluster.ChangeMember(ctx, request.Action, request.Member, request.Expected, p.memberApplied)
		}
		if err == nil && request.Action == "remove" {
			err = p.revokeMemberTransport(request.Member)
		}
	}
	if err == nil {
		op.State = "complete"
		op.Error = ""
	} else {
		op.Error = err.Error()
	}
	op.Updated = time.Now()
	if save := p.store.update(func(d *DiskState) error {
		for i := range d.MembershipOperations {
			if d.MembershipOperations[i].Request.ID == request.ID {
				d.MembershipOperations[i] = op
				return nil
			}
		}
		return errors.New("member operation missing")
	}); save != nil {
		return op, save
	}
	return op, err
}

func (p *nodePlane) admitMember(request membershipRequest) error {
	return p.store.update(func(d *DiskState) error { return p.prepareAdmission(d, request) })
}

// Used on a detached snapshot for preflight and again inside the authoritative
// update. No admission policy is skipped when applying the actual change.
func (p *nodePlane) prepareAdmission(d *DiskState, request membershipRequest) error {
	if request.Peer == nil || request.Peer.ID != request.Member {
		return errors.New("matching peer identity required")
	}
	peers := append([]ClusterPeer(nil), d.MemberTrust...)
	if d.MemberTrust == nil {
		peers = append(peers, p.cluster.Configuration().Peers...)
	}
	found := false
	for i, peer := range peers {
		if peer.ID == request.Member {
			if peer.PublicKey != request.Peer.PublicKey {
				return errors.New("identity replacement requires a new member ID")
			}
			if request.Action == "admit" && peer != *request.Peer {
				return errors.New("member already admitted; use endpoint update")
			}
			peers[i] = *request.Peer
			found = true
		}
	}
	if !found {
		if request.Action == "endpoint" {
			return errors.New("member is not admitted")
		}
		peers = append(peers, *request.Peer)
	}
	if err := p.cluster.ValidatePeers(peers); err != nil {
		return err
	}
	controlPeers := d.ControlPeers
	if controlPeers == nil {
		controlPeers = append([]control.Peer(nil), p.config.Peers...)
	}
	roles := request.Roles
	if len(roles) == 0 {
		roles = []string{"controller"}
		for _, prior := range controlPeers {
			if prior.ID == request.Member {
				roles = prior.Roles
			}
		}
	}
	cp := control.Peer{ID: request.Member, URL: request.Peer.URL, Pin: request.Peer.Pin, PublicKey: request.Peer.PublicKey, Roles: roles, DiscoverURL: request.Peer.ControlURL, DiscoverPin: request.Peer.ControlPin}
	if !cp.Has("controller") {
		return errors.New("Raft admission requires controller role")
	}
	if err := control.ValidatePeers([]control.Peer{cp}); err != nil {
		return err
	}
	updated := false
	for i, peer := range controlPeers {
		if peer.ID == cp.ID {
			controlPeers[i] = cp
			updated = true
		}
	}
	if !updated {
		controlPeers = append(controlPeers, cp)
	}
	d.MemberTrust = peers
	d.ControlPeers = controlPeers
	audit(d, "cluster."+request.Action, request.Member)
	return nil
}
func (p *nodePlane) revokeMemberTransport(id string) error {
	return p.store.update(func(d *DiskState) error {
		peers := d.MemberTrust
		if peers == nil {
			peers = p.cluster.Configuration().Peers
		}
		next := []ClusterPeer{}
		for _, peer := range peers {
			if peer.ID != id {
				next = append(next, peer)
			}
		}
		d.MemberTrust = next
		// Online role trust is deliberately separate. Removing a voter must not
		// silently revoke an independently authorized gateway/coordinator.
		audit(d, "cluster.remove", id)
		return nil
	})
}
