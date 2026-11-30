package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"stunturn/internal/model"
)

// SelectionSpec reserves a bounded priority window for temporary destination
// selectors. It does not change the immutable packet ACL or grant a route to a
// different interface. Existing bound flows use the permanent source fallback.
type SelectionSpec struct {
	Priority int     `json:"priority"`
	Capacity int     `json:"capacity"`
	UID      *uint32 `json:"uid,omitempty"`
}

const MaxSelectionLease = 5 * time.Minute

// Internal execution resource, never accepted in a browser-supplied plan.
const destinationSelection Kind = "destination-selection"

type AddressSelection struct {
	Address string    `json:"address"`
	Until   time.Time `json:"until"`
}
type SelectRequest struct {
	TransactionRef
	Addresses []AddressSelection `json:"addresses"`
}
type selectedAddress struct {
	AddressSelection
	Priority int  `json:"priority"`
	Applied  bool `json:"applied"`
}

type selectionDriver interface {
	CheckSelection(context.Context, Resource) error
}

func selectionTable(r Request) int {
	for _, res := range r.Resources {
		if res.Kind == Route {
			var s RouteSpec
			_ = json.Unmarshal(res.Spec, &s)
			return s.Table
		}
	}
	return 0
}
func selectionResource(r Request, v selectedAddress) Resource {
	a := netip.MustParseAddr(v.Address)
	s := RuleSpec{LocalOnly: true, Destination: netip.PrefixFrom(a, a.BitLen()).String(), Table: selectionTable(r), Priority: v.Priority, UID: r.Selection.UID}
	s.Source = "0.0.0.0/32"
	if a.Is6() {
		for _, res := range r.Resources {
			if res.Kind == Route {
				var routes RouteSpec
				_ = json.Unmarshal(res.Spec, &routes)
				for _, route := range routes.Routes {
					if route.Destination == "::/0" && !route.Blackhole {
						s.Source = route.Source + "/128"
					}
				}
			}
		}
	}
	b, _ := json.Marshal(s)
	return Resource{Kind: destinationSelection, ID: "selection-" + v.Address, Spec: b}
}

func validateSelectionSpec(r Request, serviceUID int) error {
	s := r.Selection
	if s == nil {
		return nil
	}
	if r.Capture == nil || r.Capture.Scope != "sources" || !r.KernelGuard || s.Capacity < 1 || s.Capacity > 256 || s.Priority < 20000 || s.Priority+s.Capacity > 29000 || s.UID != nil && (*s.UID == ^uint32(0) || uint64(*s.UID) == uint64(serviceUID)) {
		return errors.New("destination selection requires bounded priorities and a source-protected packet interface")
	}
	bypass := map[string]bool{}
	for _, res := range r.Resources {
		if res.Kind != Rule {
			continue
		}
		var rule RuleSpec
		if json.Unmarshal(res.Spec, &rule) != nil {
			return errors.New("invalid selection rule")
		}
		if rule.Priority >= s.Priority && rule.Priority < s.Priority+s.Capacity {
			return errors.New("selection window overlaps a fixed rule")
		}
		if rule.BypassService && rule.Priority < s.Priority {
			bypass[ruleFamily(rule)] = true
		}
		if rule.Source != "" && rule.Priority >= s.Priority {
			return errors.New("source fallback must precede destination selection")
		}
	}
	for _, source := range r.Capture.Sources {
		if !bypass[familyOf(source)] {
			return errors.New("destination selection needs service underlay bypass for each family")
		}
	}
	return nil
}

func selectionAddressAllowed(r Request, text string) bool {
	if r.Capture == nil || r.Capture.Scope != "sources" {
		return false
	}
	a, err := netip.ParseAddr(text)
	if err != nil || a.String() != text || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	family := false
	for _, source := range r.Capture.Sources {
		p, _ := netip.ParsePrefix(source)
		if p.Addr().Is6() == a.Is6() {
			family = true
		}
	}
	if !family {
		return false
	}
	for _, res := range r.Resources {
		if res.Kind != Firewall {
			continue
		}
		var g GuardSpec
		if json.Unmarshal(res.Spec, &g) != nil {
			return false
		}
		if g.PublicOnly {
			for _, p := range model.PublicAddressExclusions() {
				if p.Contains(a) {
					return false
				}
			}
			if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
				return false
			}
		}
		for _, text := range g.Destinations {
			p, _ := netip.ParsePrefix(text)
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

func validateSelectionJournal(t *transaction) error {
	if len(t.Selections) == 0 {
		return nil
	}
	if t.Request.Selection == nil || len(t.Selections) > t.Request.Selection.Capacity {
		return errors.New("invalid selection journal capacity")
	}
	used := map[int]bool{}
	for key, v := range t.Selections {
		if key != v.Address || !selectionAddressAllowed(t.Request, key) || v.Until.IsZero() || v.Priority < t.Request.Selection.Priority || v.Priority >= t.Request.Selection.Priority+t.Request.Selection.Capacity || used[v.Priority] {
			return errors.New("invalid selection journal entry")
		}
		used[v.Priority] = true
	}
	return nil
}

// pruneSelections removes only exactly owned rules. Expiration removes a
// destination selector, never its source fallback, ACL or interface. A helper
// restart never re-creates an expired or partially applied selection.
func (m *Transactions) pruneSelections(ctx context.Context, t *transaction, all bool) error {
	for key, v := range t.Selections {
		if !all && v.Applied && m.now().Before(v.Until) {
			continue
		}
		if err := m.driver.Remove(ctx, t.Request.Owner, t.Token, selectionResource(t.Request, v)); err != nil {
			return err
		}
		delete(t.Selections, key)
		if err := m.persist(); err != nil {
			t.Selections[key] = v
			return err
		}
	}
	return nil
}

// Select is reachable only through the service-UID-authenticated helper socket.
// The application must revalidate its DNS and target bindings before calling.
// No target can exceed the confirmed transaction's immutable packet authority.
func (m *Transactions) Select(ctx context.Context, req SelectRequest) ([]AddressSelection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return nil, err
	}
	t := m.state.Entries[ownerKey(req.Owner)]
	if t == nil || t.Token != req.Transaction || t.Phase != "confirmed" || t.Error != "" || t.Request.Selection == nil {
		return nil, errors.New("destination selection unavailable")
	}
	if len(req.Addresses) == 0 || len(req.Addresses) > 64 {
		return nil, errors.New("invalid destination selection batch")
	}
	now := m.now()
	seen := map[string]bool{}
	for _, v := range req.Addresses {
		if seen[v.Address] || !selectionAddressAllowed(t.Request, v.Address) || !v.Until.After(now) || v.Until.After(now.Add(MaxSelectionLease)) {
			return nil, errors.New("selection exceeds current scope or lifetime")
		}
		seen[v.Address] = true
	}
	for _, other := range m.state.Entries {
		if err := m.pruneSelections(ctx, other, false); err != nil {
			return nil, err
		}
	}
	for _, other := range m.state.Entries {
		if other == t {
			continue
		}
		for address := range seen {
			if _, exists := other.Selections[address]; exists {
				return nil, errors.New("destination already selects another binding")
			}
		}
	}
	additional := 0
	for address := range seen {
		if _, ok := t.Selections[address]; !ok {
			additional++
		}
	}
	if len(t.Selections)+additional > t.Request.Selection.Capacity {
		return nil, errors.New("destination selection capacity reached")
	}
	total := additional
	for _, other := range m.state.Entries {
		total += len(other.Selections)
	}
	if total > 4096 {
		return nil, errors.New("node destination selection capacity reached")
	}
	checker, ok := m.driver.(selectionDriver)
	if !ok {
		return nil, errors.New("driver does not support destination selection")
	}
	for _, r := range t.Request.Resources {
		if err := m.driver.Verify(ctx, req.Owner, t.Token, r); err != nil {
			return nil, err
		}
	}
	if t.Selections == nil {
		t.Selections = map[string]selectedAddress{}
	}
	used := map[int]bool{}
	for _, v := range t.Selections {
		used[v.Priority] = true
	}
	result := []AddressSelection{}
	for _, wanted := range req.Addresses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !m.now().Before(wanted.Until) {
			return nil, errors.New("selection expired during admission")
		}
		v, exists := t.Selections[wanted.Address]
		if exists {
			if err := m.driver.Verify(ctx, req.Owner, t.Token, selectionResource(t.Request, v)); err != nil {
				return nil, err
			}
			if wanted.Until.After(v.Until) {
				v.Until = wanted.Until
			}
		} else {
			priority := t.Request.Selection.Priority
			for used[priority] {
				priority++
			}
			used[priority] = true
			v = selectedAddress{AddressSelection: wanted, Priority: priority}
			if err := checker.CheckSelection(ctx, selectionResource(t.Request, v)); err != nil {
				return nil, err
			}
		}
		previous := t.Selections[wanted.Address]
		t.Selections[wanted.Address] = v
		if err := m.persist(); err != nil {
			if exists {
				t.Selections[wanted.Address] = previous
			} else {
				delete(t.Selections, wanted.Address)
			}
			return nil, err
		}
		if !exists {
			r := selectionResource(t.Request, v)
			if err := m.driver.Create(ctx, req.Owner, t.Token, r); err != nil {
				return nil, err
			}
			if err := m.driver.Verify(ctx, req.Owner, t.Token, r); err != nil {
				return nil, err
			}
			v.Applied = true
			t.Selections[wanted.Address] = v
			if err := m.persist(); err != nil {
				v.Applied = false
				t.Selections[wanted.Address] = v
				return nil, err
			}
		}
		result = append(result, v.AddressSelection)
	}
	for _, v := range result {
		if !m.now().Before(v.Until) {
			return nil, errors.New("selection expired before admission completed")
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Address < result[j].Address })
	return result, nil
}

func selectionKeys(s *SelectionSpec) []string {
	if s == nil {
		return nil
	}
	out := []string{}
	for i := 0; i < s.Capacity; i++ {
		out = append(out, fmt.Sprint("priority:", s.Priority+i))
	}
	return out
}
