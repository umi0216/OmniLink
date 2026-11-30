package routing

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"stunturn/internal/model"
	"stunturn/internal/storage"
)

type aliasEntry struct {
	Parent  model.ResourceRef `json:"parent"`
	Binding model.ResourceRef `json:"binding"`
	Name    string            `json:"name"`
	Until   time.Time         `json:"until"`
}
type aliasDisk struct {
	Schema  int                   `json:"schema"`
	Entries map[string]aliasEntry `json:"entries"`
}

// Cache holds only bounded, correlated endpoint aliases, never authority. The
// administrator's policy remains in its DNS AccessBinding. Every observation
// calls Admit again, including alias-only responses with no IP yet available.
type Cache struct {
	mu   sync.Mutex
	path string
	disk aliasDisk
	now  func() time.Time
	save func(string, any) error
}

func aliasKey(parent model.ResourceRef, name string) string { return model.Digest([]any{parent, name}) }
func OpenCache(path string) (*Cache, error) {
	c := &Cache{path: path, disk: aliasDisk{Schema: 1, Entries: map[string]aliasEntry{}}, now: time.Now, save: storage.WriteJSON}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > 2<<20 || json.Unmarshal(b, &c.disk) != nil || c.disk.Schema != 1 || c.disk.Entries == nil || len(c.disk.Entries) > 4096 {
		return nil, errors.New("invalid DNS routing alias cache")
	}
	for key, v := range c.disk.Entries {
		name, err := canonicalName(v.Name)
		if err != nil || name != v.Name || key != aliasKey(v.Parent, v.Name) || v.Parent.Network == "" || v.Parent.ID == "" || v.Parent.Revision == "" || v.Binding.Network != v.Parent.Network || v.Binding.ID == "" || v.Binding.Revision == "" || v.Until.IsZero() {
			return nil, errors.New("invalid DNS routing alias entry")
		}
		if !c.now().Before(v.Until) {
			delete(c.disk.Entries, key)
		}
	}
	return c, nil
}

// Admit must finish Network Manager selection before returning. It must validate
// both the current DNS binding and the exact referenced packet binding. Even an
// empty address slice requires a healthy configured destination selector.
type Admit func(context.Context, model.ResourceRef, []ResolvedAddress) error

func (c *Cache) Observe(ctx context.Context, parent model.ResourceRef, rules []DomainSelector, q dnsmessage.Question, reply *dnsmessage.Message, admit Admit) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if reply == nil || admit == nil {
		return errors.New("DNS routing observer unavailable")
	}
	if err := ValidateDomainSelectors(parent.Network, rules); err != nil {
		return err
	}
	name, err := canonicalName(q.Name.String())
	if err != nil {
		return err
	}
	target, matched, err := MatchDomain(rules, name)
	if err != nil {
		return err
	}
	now := c.now()
	limit := now.Add(MaxDNSTTL)
	c.mu.Lock()
	cached, exists := c.disk.Entries[aliasKey(parent, name)]
	c.mu.Unlock()
	if exists && now.Before(cached.Until) {
		if !slices.ContainsFunc(rules, func(r DomainSelector) bool { return r.Binding == cached.Binding }) {
			return errors.New("DNS alias refers outside configured exits")
		}
		if matched && target != cached.Binding {
			return errors.New("DNS alias conflicts with configured exit")
		}
		if !matched {
			target, matched = cached.Binding, true
			if cached.Until.Before(limit) {
				limit = cached.Until
			}
		}
	}
	if !matched {
		return nil
	}
	if q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA && q.Type != dnsmessage.TypeSVCB && q.Type != dnsmessage.TypeHTTPS {
		return nil
	}
	selection, err := DNSAddresses(q, *reply, now)
	if err != nil {
		return err
	}
	for i := range selection.Addresses {
		if limit.Before(selection.Addresses[i].Until) {
			selection.Addresses[i].Until = limit
		}
	}
	for i := range selection.Related {
		if limit.Before(selection.Related[i].Until) {
			selection.Related[i].Until = limit
		}
	}
	if err = admit(ctx, target, selection.Addresses); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Only bounded state is locked. Kernel admission and transport I/O never run
	// under this cache mutex, and concurrent alias conflicts are checked again.
	c.mu.Lock()
	defer c.mu.Unlock()
	now = c.now()
	next := aliasDisk{Schema: 1, Entries: map[string]aliasEntry{}}
	for key, v := range c.disk.Entries {
		if now.Before(v.Until) {
			next.Entries[key] = v
		}
	}
	for _, v := range selection.Related {
		other, found, e := MatchDomain(rules, v.Name)
		if e != nil {
			return e
		}
		if found && other != target {
			return errors.New("service alias selects a conflicting configured exit")
		}
		key := aliasKey(parent, v.Name)
		entry := aliasEntry{Parent: parent, Binding: target, Name: v.Name, Until: v.Until}
		if old, ok := next.Entries[key]; ok {
			if old.Binding != target {
				return errors.New("service alias already selects another exit")
			}
			if old.Until.After(entry.Until) {
				entry.Until = old.Until
			}
		}
		next.Entries[key] = entry
	}
	if len(next.Entries) > 4096 {
		return errors.New("DNS routing alias capacity reached")
	}
	for _, a := range selection.Addresses {
		if a.Until.Before(limit) {
			limit = a.Until
		}
	}
	for _, v := range selection.Related {
		if v.Until.Before(limit) {
			limit = v.Until
		}
	}
	if !limit.After(now.Add(time.Second)) {
		return errors.New("DNS routing lifetime elapsed during admission")
	}
	if len(selection.Related) > 0 {
		if err = c.save(c.path, next); err != nil {
			return err
		}
		c.disk = next
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	seconds := uint32(limit.Sub(c.now()) / time.Second)
	if seconds == 0 || seconds > uint32(MaxDNSTTL/time.Second) {
		return errors.New("DNS routing lifetime elapsed before reply")
	}
	// Preserve all records and service parameters. OPT's TTL field carries EDNS
	// flags and must never be treated as a cache lifetime.
	for _, section := range [][]dnsmessage.Resource{reply.Answers, reply.Authorities, reply.Additionals} {
		for i := range section {
			if section[i].Header.Type != dnsmessage.TypeOPT {
				section[i].Header.TTL = min(section[i].Header.TTL, seconds)
			}
		}
	}
	return nil
}
