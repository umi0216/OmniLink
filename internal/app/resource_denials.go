package app

import (
	"cmp"
	"encoding/json"
	"errors"
	"os"
	"sort"

	"stunturn/internal/model"
	"stunturn/internal/storage"
)

// Explicit revocations are monotonic negative knowledge. A later stale cached
// assignment cannot restore a revoked version, even after a process restart.
// Absence from a filtered view is NOT a revocation.
type resourceDenial struct {
	Kind string            `json:"kind"`
	Ref  model.ResourceRef `json:"ref"`
}
type denialDisk struct {
	Schema    int              `json:"schema"`
	Entries   []resourceDenial `json:"entries"`
	Exhausted bool             `json:"exhausted,omitempty"`
}

func (s *bindingStore) readDenials() error {
	s.denials = map[resourceDenial]bool{}
	b, err := os.ReadFile(s.path + ".revocations.json")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var disk denialDisk
	if err = json.Unmarshal(b, &disk); err != nil {
		return err
	}
	if disk.Schema != 1 || len(disk.Entries) > 4096 {
		return errors.New("unsupported revocation journal")
	}
	s.denialExhausted = disk.Exhausted
	if disk.Exhausted {
		s.denialError = errors.New("revocation journal capacity reached; resource access blocked")
	}
	for _, entry := range disk.Entries {
		if !validResourceRef(entry.Ref) || s.denials[entry] {
			return errors.New("invalid revocation journal reference")
		}
		switch entry.Kind {
		case "grant", "service", "address", "mac", "bridge":
		default:
			return errors.New("invalid revocation journal kind")
		}
		s.denials[entry] = true
	}
	return nil
}

// Caller holds the binding lock. Persist only newly learned denials, never
// heartbeats or successful packet access. A failed write closes resource access
// until the pending journal is successfully written.
func (s *bindingStore) rememberDenials(view *resourceState) error {
	if s.denials == nil {
		s.denials = map[resourceDenial]bool{}
	}
	changed := false
	add := func(kind string, ref model.ResourceRef) {
		if s.denialExhausted {
			return
		}
		key := resourceDenial{kind, ref}
		if !s.denials[key] {
			if len(s.denials) >= 4096 {
				s.denialExhausted = true
				changed = true
				return
			}
			s.denials[key] = true
			changed = true
		}
	}
	for _, g := range view.Grants {
		if !g.Enabled {
			add("grant", g.Ref)
		}
	}
	for _, v := range view.Services {
		if v.Revoked {
			add("service", v.Definition.Ref)
		}
	}
	for _, a := range view.Addresses {
		if !a.Enabled {
			add("address", a.Ref)
		}
	}
	for _, a := range view.MACs {
		if !a.Enabled {
			add("mac", a.Ref)
		}
	}
	for _, d := range view.BridgeDomains {
		if !d.Enabled {
			add("bridge", d.Ref)
		}
	}
	if !changed && !s.denialPending {
		return s.denialError
	}
	disk := denialDisk{Schema: 1, Exhausted: s.denialExhausted, Entries: make([]resourceDenial, 0, len(s.denials))}
	for key := range s.denials {
		disk.Entries = append(disk.Entries, key)
	}
	sort.Slice(disk.Entries, func(i, j int) bool {
		a, b := disk.Entries[i], disk.Entries[j]
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Ref.Network, b.Ref.Network), cmp.Compare(a.Ref.ID, b.Ref.ID), cmp.Compare(a.Ref.Revision, b.Ref.Revision)) < 0
	})
	s.denialError = storage.WriteJSON(s.path+".revocations.json", disk)
	s.denialPending = s.denialError != nil
	if s.denialExhausted && s.denialError == nil {
		s.denialError = errors.New("revocation journal capacity reached; resource access blocked")
	}
	return s.denialError
}

func (m *ClientManager) checkKnownResourceDenial(p PeerRule) error {
	if p.ResourceGrant == nil || m.bindings == nil {
		return nil
	}
	s := m.bindings
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.knownDenial(p)
}

// Caller holds the binding lock.
func (s *bindingStore) knownDenial(p PeerRule) error {
	if p.ResourceGrant == nil {
		return nil
	}
	if s.denialError != nil {
		return errors.New("revocation journal unavailable")
	}
	denied := func(kind string, ref model.ResourceRef) bool { return s.denials[resourceDenial{kind, ref}] }
	if denied("grant", p.ResourceGrant.Ref) || denied("service", p.ResourceGrant.Service) {
		return errors.New("authority has revoked this grant or service version")
	}
	addressDenied := func(policy *model.SourcePolicy) bool {
		if policy != nil {
			for _, a := range policy.Allocations {
				if denied("address", a.Ref) {
					return true
				}
			}
		}
		return false
	}
	if addressDenied(p.Sources) || addressDenied(p.Targets) {
		return errors.New("authority has revoked address ownership")
	}
	for _, policy := range []*model.FrameSourcePolicy{p.FrameSources, p.FrameTargets} {
		if policy == nil {
			continue
		}
		if denied("bridge", policy.Domain.Ref) {
			return errors.New("authority has revoked the bridge domain")
		}
		for _, source := range policy.Sources {
			if denied("mac", source.Allocation.Ref) || addressDenied(&source.IPs) {
				return errors.New("authority has revoked frame ownership")
			}
		}
	}
	return nil
}

// plan compiles positive authority and overlays previously received revocations.
// Callers hold s.mu; it neither acquires authority nor performs network I/O.
func (s *bindingStore) plan(b model.AccessBinding) (PeerRule, error) {
	p, err := resourceRule(s.view, b)
	if err == nil {
		err = s.knownDenial(p)
	}
	return p, err
}
