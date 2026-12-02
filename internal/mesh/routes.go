package mesh

import (
	"errors"
	"net/netip"
	"slices"
	"sort"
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
	metric := 100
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
}

// Route describes only attached, authenticated sessions. Its existence is not
// permission to send: every selection and actual send still checks the guard.
type Route struct {
	Prefix     string `json:"prefix"`
	Session    string `json:"session"`
	Peer       string `json:"peer"`
	Profile    string `json:"profile"`
	Metric     int    `json:"metric"`
	Direction  string `json:"direction"`
	Preference string `json:"preference"`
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
	r.rebuild()
	return nil
}

func (r *Router) rebuildRoutes() {
	var candidates []routeCandidate
	for _, l := range r.links {
		for _, prefix := range l.prefixes {
			candidates = append(candidates, routeCandidate{prefix, l, metricFor(l, r.preferences)})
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
		if a.metric != b.metric {
			return a.metric < b.metric
		}
		if a.link.ID != b.link.ID {
			return a.link.ID < b.link.ID
		}
		return a.prefix.String() < b.prefix.String()
	})
	r.routes = candidates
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
		result = append(result, Route{Prefix: c.prefix.String(), Session: c.link.ID, Peer: c.link.Peer, Profile: c.link.Profile, Metric: c.metric, Direction: direction, Preference: preference})
	}
	return result
}
