package app

import (
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
)

// A release is a durable, one-way barrier. Expiry and missing heartbeats never
// count as proof. Every recorded participant must fence this exact challenge.
type addressReleaseParticipant struct {
	Node     string `json:"node"`
	Identity string `json:"identity"`
}
type addressRelease struct {
	Allocation   model.ResourceRef           `json:"allocation"`
	Challenge    string                      `json:"challenge"`
	Participants []addressReleaseParticipant `json:"participants"`
	State        string                      `json:"state"`
}
type addressFenceAck struct {
	Allocation model.ResourceRef `json:"allocation"`
	Challenge  string            `json:"challenge"`
	Identity   string            `json:"identity"`
}

func addressIdentity(n EnrolledNode) string {
	return model.Digest([]string{n.ID, n.PublicKey, n.Token})
}
func (s *resourceState) addressRelease(ref model.ResourceRef) (addressRelease, bool) {
	for _, v := range s.AddressReleases {
		if v.Allocation == ref {
			return v, true
		}
	}
	return addressRelease{}, false
}
func (s *resourceState) addressReleased(ref model.ResourceRef) bool {
	v, ok := s.addressRelease(ref)
	return ok && v.State == "released"
}
func (s *resourceState) reservedAddresses() []model.AddressAllocation {
	var out []model.AddressAllocation
	for _, a := range s.Addresses {
		if !s.addressReleased(a.Ref) {
			out = append(out, a)
		}
	}
	return out
}
func (s *resourceState) addressGeneration(domain string, prefixes []string) (uint64, error) {
	wanted, err := model.ParseSourceSet(prefixes)
	if err != nil {
		return 0, err
	}
	generation := uint64(1)
	for _, a := range s.Addresses {
		if a.RoutingDomain != domain || !s.addressReleased(a.Ref) {
			continue
		}
		prior, err := model.ParseSourceSet(a.Prefixes)
		if err != nil {
			return 0, err
		}
		if prior.Overlaps(wanted) {
			if a.Generation == ^uint64(0) {
				return 0, errors.New("address generation exhausted")
			}
			generation = max(generation, a.Generation+1)
		}
	}
	return generation, nil
}
func (s *resourceState) validateAddressReleases() error {
	if len(s.AddressReleases) > 256 || len(s.AddressReleases) > 0 && s.Schema < 11 {
		return errors.New("address release requires schema 11")
	}
	seen := map[model.ResourceRef]bool{}
	total := 0
	for _, v := range s.AddressReleases {
		a, ok := s.address(v.Allocation)
		if !ok || a.Enabled || seen[v.Allocation] || !validDigest(v.Challenge) || (v.State != "draining" && v.State != "released") || len(v.Participants) == 0 || len(v.Participants) > 256 {
			return errors.New("invalid address release barrier")
		}
		seen[v.Allocation] = true
		nodes := map[string]bool{}
		for _, p := range v.Participants {
			if p.Node == "" || len(p.Node) > 128 || !validDigest(p.Identity) || nodes[p.Node] {
				return errors.New("invalid address release participant")
			}
			nodes[p.Node] = true
		}
		if !nodes[a.Owner] {
			return errors.New("address owner must confirm release")
		}
		total += len(v.Participants)
	}
	if total > 4096 {
		return errors.New("address release participant budget exhausted")
	}
	return nil
}
func addressReleaseTransition(before, after *resourceState) error {
	for _, old := range before.AddressReleases {
		next, ok := after.addressRelease(old.Allocation)
		if !ok || old.State == "released" && next.State != "released" {
			return errors.New("address fence cannot disappear or reopen")
		}
		next.State = old.State
		if model.Digest(old) != model.Digest(next) {
			return errors.New("address fence identity and participants are immutable")
		}
	}
	for _, v := range after.AddressReleases {
		if _, ok := before.addressRelease(v.Allocation); !ok && v.State != "draining" {
			return errors.New("release must first commit a draining barrier")
		}
	}
	for _, a := range after.Addresses {
		if _, existed := before.address(a.Ref); existed {
			continue
		}
		generation, err := before.addressGeneration(a.RoutingDomain, a.Prefixes)
		if err != nil || a.Generation != generation {
			return errors.New("new address generation must follow released ownership")
		}
	}
	return nil
}
func (g *Gateway) activateAddressRelease(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 11)
		audit(d, "address.release.activate", d.Resources.Network)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

type addressReleaseRequest struct {
	ID        string            `json:"request_id"`
	Ref       model.ResourceRef `json:"ref"`
	Challenge string            `json:"challenge,omitempty"`
}

func (g *Gateway) releaseAddress(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in addressReleaseRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || !validResourceRef(in.Ref) || r.PathValue("id") != in.Ref.ID {
		httpx.Error(w, 400, errors.New("request and full address reference required"))
		return
	}
	finish := r.PathValue("operation") == "finish"
	if r.PathValue("operation") != "" && !finish {
		http.Error(w, "unsupported release operation", 400)
		return
	}
	hash := model.Digest([]any{"address.release", finish, in})
	var result addressRelease
	err := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 11 {
			return errors.New("activate address release schema 11 first")
		}
		if _, done, err := s.receipt(in.ID, hash); err != nil {
			return err
		} else if done {
			result, _ = s.addressRelease(in.Ref)
			return nil
		}
		a, ok := s.address(in.Ref)
		if !ok {
			return errors.New("address revision missing")
		}
		existing, exists := s.addressRelease(in.Ref)
		if finish {
			if !exists || existing.Challenge != in.Challenge {
				return errors.New("release barrier changed or missing")
			}
			if existing.State != "released" {
				waiting := g.addressFenceWaiting(*d, existing)
				if len(waiting) != 0 {
					return errors.New("等待节点持久化撤销并清理网络资源：" + joinNodes(waiting))
				}
				for i := range s.AddressReleases {
					if s.AddressReleases[i].Allocation == in.Ref {
						s.AddressReleases[i].State = "released"
						result = s.AddressReleases[i]
					}
				}
			} else {
				result = existing
			}
		} else {
			if exists {
				return errors.New("address release already exists")
			}
			// Include every current or historical recipient of this allocation. A
			// removed historical participant is not silently waived: restore its
			// original identity to drain it, or retain the reservation.
			nodes := map[string]bool{a.Owner: true}
			for _, n := range d.Nodes {
				nodes[n.ID] = true
			}
			for _, grant := range s.Grants {
				nodes[grant.Consumer] = true
				nodes[grant.Provider] = true
			}
			delete(nodes, "*")
			result = addressRelease{Allocation: in.Ref, Challenge: hash, State: "draining"}
			for id := range nodes {
				view := resourceViewFor(s, id)
				if _, related := view.address(in.Ref); !related {
					continue
				}
				var found *EnrolledNode
				for i := range d.Nodes {
					if d.Nodes[i].ID == id {
						found = &d.Nodes[i]
						break
					}
				}
				if found == nil {
					return errors.New("历史参与节点身份缺失，保留地址；不能跳过确认")
				}
				result.Participants = append(result.Participants, addressReleaseParticipant{id, addressIdentity(*found)})
			}
			sort.Slice(result.Participants, func(i, j int) bool { return result.Participants[i].Node < result.Participants[j].Node })
			for i := range s.Addresses {
				if s.Addresses[i].Ref == in.Ref {
					s.Addresses[i].Enabled = false
				}
			}
			s.AddressReleases = append(s.AddressReleases, result)
		}
		audit(d, "address.release."+result.State, in.Ref.ID)
		return s.remember(in.ID, hash, in.Ref)
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	g.reconcileResourcePairs()
	httpx.Reply(w, 200, result)
}
func joinNodes(nodes []string) string { return strings.Join(nodes, ", ") }
func (g *Gateway) addressFenceWaiting(d DiskState, v addressRelease) []string {
	var waiting []string
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	for _, p := range v.Participants {
		known := false
		for _, n := range d.Nodes {
			if n.ID == p.Node && addressIdentity(n) == p.Identity {
				known = true
			}
		}
		ack := addressFenceAck{v.Allocation, v.Challenge, p.Identity}
		if !known || time.Since(g.peering.seen[p.Node]) > 20*time.Second || !slices.Contains(g.peering.catalog[p.Node].AddressFences, ack) {
			waiting = append(waiting, p.Node)
		}
	}
	return waiting
}
func (g *Gateway) addressReleaseStatus(w http.ResponseWriter, r *http.Request) {
	d := g.store.snapshot()
	if d.Resources == nil {
		http.Error(w, "resource state missing", 409)
		return
	}
	for _, v := range d.Resources.AddressReleases {
		if v.Allocation.ID == r.PathValue("id") {
			httpx.Reply(w, 200, map[string]any{"release": v, "waiting": g.addressFenceWaiting(d, v)})
			return
		}
	}
	http.NotFound(w, r)
}
