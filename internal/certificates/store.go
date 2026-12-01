package certificates

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/storage"
)

type Source struct {
	Kind   string `json:"kind"` // import, certbot, issuer
	Domain string `json:"domain,omitempty"`
	Zone   string `json:"zone,omitempty"`
	Email  string `json:"email,omitempty"`
}
type Entry struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Domains    []string           `json:"domains"`
	Source     Source             `json:"source"`
	Material   Material           `json:"material"`
	Published  *model.ResourceRef `json:"published,omitempty"`
	Generation uint64             `json:"generation"`
	Error      string             `json:"error,omitempty"`
}
type Received struct {
	Asset       model.ResourceRef `json:"asset"`
	Grant       model.ResourceRef `json:"grant"`
	Selection   Selection         `json:"selection"`
	Material    Material          `json:"material"`
	Generation  uint64            `json:"generation"`
	CSR         string            `json:"csr,omitempty"`
	CSRKey      string            `json:"csr_key,omitempty"`
	NextAttempt time.Time         `json:"next_attempt,omitempty"`
	Error       string            `json:"error,omitempty"`
}
type Panel struct {
	Enabled bool   `json:"enabled"`
	Domain  string `json:"domain"`
	Asset   string `json:"asset,omitempty"`
	Mode    string `json:"mode"` // existing or ingress443
}
type PendingPanel struct {
	Previous Panel     `json:"previous"`
	Token    string    `json:"token"`
	Deadline time.Time `json:"deadline"`
}
type Issuance struct {
	ID          string            `json:"id"`
	Asset       model.ResourceRef `json:"asset"`
	Grant       model.ResourceRef `json:"grant"`
	Consumer    string            `json:"consumer"`
	Domain      string            `json:"domain"`
	Usage       string            `json:"usage"`
	CSR         string            `json:"csr"`
	Certificate string            `json:"certificate,omitempty"`
	Error       string            `json:"error,omitempty"`
	NextAttempt time.Time         `json:"next_attempt"`
}
type Disk struct {
	Issuances []Issuance    `json:"issuances,omitempty"`
	Schema    int           `json:"schema"`
	Entries   []Entry       `json:"entries"`
	Received  []Received    `json:"received"`
	Panel     Panel         `json:"panel"`
	Pending   *PendingPanel `json:"pending,omitempty"`
}
type Store struct {
	mu   sync.Mutex
	file string
	disk Disk
}

func OpenStore(file string) (*Store, error) {
	s := &Store{file: file, disk: Disk{Schema: 1}}
	b, e := os.ReadFile(file)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if e == nil {
		if e = json.Unmarshal(b, &s.disk); e != nil {
			return nil, e
		}
		if s.disk.Schema != 1 || len(s.disk.Entries) > 128 || len(s.disk.Received) > 128 || len(s.disk.Issuances) > 256 {
			return nil, errors.New("unsupported certificate store")
		}
		// A process restart never commits an unconfirmed panel switch.
		if s.disk.Pending != nil {
			s.disk.Panel = s.disk.Pending.Previous
			s.disk.Pending = nil
			if e = storage.WriteJSON(file, s.disk); e != nil {
				return nil, e
			}
		}
	}
	return s, nil
}
func cloneDisk(d Disk) Disk {
	out := d
	out.Entries = slices.Clone(d.Entries)
	for i, e := range out.Entries {
		out.Entries[i].Domains = slices.Clone(e.Domains)
		if e.Published != nil {
			ref := *e.Published
			out.Entries[i].Published = &ref
		}
	}
	out.Received = slices.Clone(d.Received)
	out.Issuances = slices.Clone(d.Issuances)
	if d.Pending != nil {
		p := *d.Pending
		out.Pending = &p
	}
	return out
}
func (s *Store) Snapshot() Disk { s.mu.Lock(); defer s.mu.Unlock(); return cloneDisk(s.disk) }
func (s *Store) Update(fn func(*Disk) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneDisk(s.disk)
	if e := fn(&next); e != nil {
		return e
	}
	if len(next.Entries) > 128 || len(next.Received) > 128 || len(next.Issuances) > 256 {
		return errors.New("certificate store capacity reached")
	}
	if e := storage.WriteJSON(s.file, next); e != nil {
		return e
	}
	s.disk = next
	return nil
}
func (s *Store) Entry(id string) (Entry, bool) {
	for _, e := range s.Snapshot().Entries {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}
