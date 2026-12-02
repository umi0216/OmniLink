package mesh

import (
	"errors"
	"net/netip"
	"slices"
	"sort"
	"stunturn/internal/transport/pathquality"
	"time"
)

// Preference is local selection intent, never a prefix advertisement or ACL.
// An empty profile applies to all carriers for the named authenticated peer.
type Preference struct {
	Node    string `json:"node"`
	Profile string `json:"profile,omitempty"`
	Metric  int    `json:"metric"`
}

func ValidatePreferences(values []Preference) error {
	if len(values) > 128 {
		return errors.New("maximum 128 route preferences")
	}
	seen := map[[2]string]bool{}
	for _, v := range values {
		key := [2]string{v.Node, v.Profile}
		if v.Node == "" || len(v.Node) > 128 || len(v.Profile) > 128 || v.Metric < 0 || v.Metric > 65535 || seen[key] {
			return errors.New("unique peer/profile and metric 0–65535 required")
		}
		seen[key] = true
	}
	return nil
}

func metricFor(l *Link, prefs []Preference) int {
	metric := l.BaseMetric
	if metric == 0 {
		metric = 100
	}
	for _, p := range prefs {
		if p.Node == l.Peer && p.Profile == "" {
			metric = p.Metric
		}
	}
	for _, p := range prefs {
		if p.Node == l.Peer && p.Profile != "" && p.Profile == l.Profile {
			metric = p.Metric
		}
	}
	return metric
}

type routeCandidate struct {
	prefix netip.Prefix
	link   *Link
	metric int
	health pathquality.Snapshot
}

type routeChoice struct {
	link  *Link
	since time.Time
}

func (r *Router) SetSelection(c pathquality.Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c = c.Normalized()
	if c != r.selection {
		r.selected = map[string]routeChoice{}
	}
	r.selection = c
	r.rebuild()
	return nil
}

// Route describes only attached, authenticated sessions. Its existence is not
// permission to send: every selection and actual send still checks the guard.
type Route struct {
	Hops       []string             `json:"hops,omitempty"`
	Prefix     string               `json:"prefix"`
	Session    string               `json:"session"`
	Peer       string               `json:"peer"`
	Profile    string               `json:"profile"`
	Metric     int                  `json:"metric"`
	Direction  string               `json:"direction"`
	Preference string               `json:"preference"`
	Health     pathquality.Snapshot `json:"health"`
}

func (r *Router) SetPreferences(p []Preference) error {
	if err := ValidatePreferences(p); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Equal(r.preferences, p) {
		return nil
	}
	r.preferences = append([]Preference(nil), p...)
	r.selected = map[string]routeChoice{}
	r.rebuild()
	return nil
}

func (r *Router) rebuildRoutes() {
	var candidates []routeCandidate
	now := r.now()
	for _, l := range r.links {
		for _, prefix := range l.prefixes {
			candidates = append(candidates, routeCandidate{prefix: prefix, link: l, metric: metricFor(l, r.preferences), health: l.Health.Snapshot(now, r.selection)})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		// Return associations precede new requests. Within either direction,
		// longest-prefix and metric precede the deterministic session tie-break.
		if a.link.Provider != b.link.Provider {
			return a.link.Provider
		}
		if a.prefix.Bits() != b.prefix.Bits() {
			return a.prefix.Bits() > b.prefix.Bits()
		}
		if a.prefix != b.prefix {
			return a.prefix.Addr().Less(b.prefix.Addr())
		}
		if a.metric != b.metric {
			return a.metric < b.metric
		}
		if a.link.ID != b.link.ID {
			return a.link.ID < b.link.ID
		}
		return a.prefix.String() < b.prefix.String()
	})
	// The first pass groups equal scopes in static preference order. Quality
	// may promote one live candidate after sufficient observation and hold time.
	choices := map[string]routeChoice{}
	for start := 0; start < len(candidates); {
		end := start + 1
		for end < len(candidates) && candidates[end].prefix == candidates[start].prefix && candidates[end].link.Provider == candidates[start].link.Provider {
			end++
		}
		group := candidates[start:end]
		key := group[0].prefix.String()
		if group[0].link.Provider {
			key = "return:" + key
		}
		choice, exists := r.selected[key]
		current := 0
		found := false
		for i, c := range group {
			if exists && c.link == choice.link {
				current = i
				found = true
				break
			}
		}
		if !found || !r.selection.Enabled {
			current = 0
			choice = routeChoice{group[0].link, now}
		}
		if r.selection.Enabled && now.Sub(choice.since) >= time.Duration(r.selection.HoldSeconds)*time.Second {
			best := current
			for i, c := range group {
				if c.health.Ready && (!group[best].health.Ready || c.health.Score(c.metric, r.selection) < group[best].health.Score(group[best].metric, r.selection)) {
					best = i
				}
			}
			if best != current && group[best].health.Ready && (!group[current].health.Ready || group[best].health.Score(group[best].metric, r.selection) < group[current].health.Score(group[current].metric, r.selection)*(1-float64(r.selection.ImprovementPercent)/100)) {
				current = best
				choice = routeChoice{group[best].link, now}
			}
		}
		choices[key] = choice
		if current != 0 {
			selected := group[current]
			copy(group[1:current+1], group[:current])
			group[0] = selected
		}
		start = end
	}
	r.selected = choices
	r.routes = candidates
	r.routeEpoch++
}

func (r *Router) Routes() []Route {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]Route, 0, len(r.routes))
	seen := map[string]bool{}
	for _, c := range r.routes {
		direction := "outbound"
		if c.link.Provider {
			direction = "return"
		}
		key := direction + ":" + c.prefix.String()
		preference := "preferred"
		if seen[key] {
			preference = "alternate"
		}
		seen[key] = true
		result = append(result, Route{Hops: slices.Clone(c.link.Hops), Prefix: c.prefix.String(), Session: c.link.ID, Peer: c.link.Peer, Profile: c.link.Profile, Metric: c.metric, Direction: direction, Preference: preference, Health: c.health})
	}
	return result
}
