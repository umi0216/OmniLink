package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"time"

	"stunturn/internal/control"
)

// Execution records belong to this machine. Replicating certificate metadata
// must never imply that this machine possesses the private key or DNS secret.
type executionState struct {
	Certificates []Certificate `json:"certificates"`
	Events       []AuditEvent  `json:"events"`
}

func executionOf(d DiskState) executionState {
	return executionState{Certificates: d.Certificates, Events: d.Events}
}
func certificateIntent(c Certificate) Certificate {
	c.Status = ""
	c.Message = ""
	c.UpdatedAt = time.Time{}
	c.ExpiresAt = time.Time{}
	c.Installed = false
	c.JobID = ""
	c.Challenge = nil
	return c
}
func authorityOnly(d DiskState) DiskState {
	d.Events = nil
	d.Certificates = append([]Certificate(nil), d.Certificates...)
	for i := range d.Certificates {
		d.Certificates[i] = certificateIntent(d.Certificates[i])
	}
	return d
}
func (s *StateStore) withExecution(d DiskState) DiskState {
	if s.runtime == nil {
		return d
	}
	r := s.runtime.Snapshot()
	d.Events = r.Events
	for i, c := range d.Certificates {
		for _, local := range r.Certificates {
			if local.Domain == c.Domain && local.OwnerID == c.OwnerID {
				c.Status = local.Status
				c.Message = local.Message
				c.UpdatedAt = local.UpdatedAt
				c.ExpiresAt = local.ExpiresAt
				c.Installed = local.Installed
				c.JobID = local.JobID
				c.Challenge = local.Challenge
				break
			}
		}
		d.Certificates[i] = c
	}
	return d
}

// Called before starting roles. A restart uses its own durable execution file,
// never another replica's execution state restored by the consensus FSM.
func (s *StateStore) splitExecution() error {
	if s.runtime != nil {
		return nil
	}
	r := executionOf(s.authority.Snapshot())
	raw, err := os.ReadFile(s.path + ".execution.json")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if err = json.Unmarshal(raw, &r); err != nil {
			return err
		}
	}
	store, err := control.New(s.path+".execution.json", r)
	if err != nil {
		return err
	}
	if err = store.Update(func(*executionState) error { return nil }); err != nil {
		return err
	}
	s.runtime = store
	raw, err = json.Marshal(authorityOnly(s.authority.Snapshot()))
	if err != nil {
		return err
	}
	return s.authority.Replace(raw)
}

func (s *StateStore) executionOwner(local, legacy string) error {
	return s.runtime.Update(func(r *executionState) error {
		for i := range r.Certificates {
			c := &r.Certificates[i]
			if c.OwnerID == "" {
				c.OwnerID = legacy
			}
			if c.OwnerID != local {
				*c = certificateIntent(*c)
			}
		}
		return nil
	})
}

func (p *nodePlane) assignLegacyOwners() error {
	d := p.store.snapshot()
	needed := false
	for _, c := range d.Certificates {
		needed = needed || c.OwnerID == ""
	}
	for _, v := range d.DNSProviders {
		needed = needed || v.OwnerID == ""
	}
	if !needed {
		return nil
	}
	return p.store.update(func(d *DiskState) error {
		for i := range d.Certificates {
			if d.Certificates[i].OwnerID == "" {
				d.Certificates[i].OwnerID = p.config.LegacyCertificateOwner
			}
		}
		for i := range d.DNSProviders {
			if d.DNSProviders[i].OwnerID == "" {
				d.DNSProviders[i].OwnerID = p.config.LegacyCertificateOwner
			}
		}
		*d = p.store.withExecution(*d)
		return nil
	})
}
func (s *StateStore) updateExecution(fn func(*DiskState) error) error {
	if s.runtime == nil {
		return s.update(fn)
	}
	s.localMu.Lock()
	defer s.localMu.Unlock()
	return s.runtime.Update(func(r *executionState) error {
		d := s.withExecution(s.authority.Snapshot())
		before, _ := json.Marshal(authorityOnly(d))
		if err := fn(&d); err != nil {
			return err
		}
		after, _ := json.Marshal(authorityOnly(d))
		if !bytes.Equal(before, after) {
			return errors.New("execution update attempted an authority mutation")
		}
		*r = executionOf(d)
		return nil
	})
}
