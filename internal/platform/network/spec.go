package network

import (
	"slices"
	"strings"
)

type InterfaceSpec struct {
	MAC       string   `json:"mac,omitempty"`
	Forward   bool     `json:"forward,omitempty"`
	Name      string   `json:"name"`
	MTU       int      `json:"mtu"`
	Addresses []string `json:"addresses"`
}
type RouteEntry struct {
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination"`
	Interface   string `json:"interface,omitempty"`
	Blackhole   bool   `json:"blackhole,omitempty"`
	Metric      int    `json:"metric"`
}
type RouteSpec struct {
	Table  int          `json:"table"`
	Routes []RouteEntry `json:"routes"`
}
type RuleSpec struct {
	LocalOnly         bool    `json:"local_only,omitempty"`
	BypassDestination bool    `json:"bypass_destination,omitempty"`
	Source            string  `json:"source,omitempty"`
	UID               *uint32 `json:"uid,omitempty"`
	Mesh              bool    `json:"mesh,omitempty"`
	Family            string  `json:"family,omitempty"`
	BypassService     bool    `json:"bypass_service,omitempty"`
	Table             int     `json:"table"`
	Priority          int     `json:"priority"`
	Destination       string  `json:"destination"`
}

// CaptureSpec selects locally originated traffic only. Exceptions are explicit
// underlay access, not additional remote-service permissions. Both IP families
// must be captured; IPv4-only plans must not silently leak IPv6.
type CaptureSpec struct {
	Scope   string        `json:"scope,omitempty"`
	Sources []string      `json:"sources,omitempty"`
	UID     *uint32       `json:"uid,omitempty"`
	Bypass  []string      `json:"bypass,omitempty"`
	Peers   []CapturePeer `json:"peers,omitempty"`
}

// A default capture may coexist with explicitly selected, independently guarded
// packet exits. The helper verifies these exact confirmed transactions; an
// interface name or prefix alone is never sufficient to bypass its output gate.
type CapturePeer struct {
	Reference TransactionRef `json:"reference"`
	Revision  string         `json:"revision"`
	Interface string         `json:"interface"`
	Sources   []string       `json:"sources"`
}

// These routes permit only link maintenance through the separate output guard;
// they are not general LAN bypass permissions.
func CaptureRouteBypasses(c *CaptureSpec) []string {
	if c == nil || c.Scope == "sources" {
		return nil
	}
	out := append(slices.Clone(c.Bypass), "255.255.255.255/32", "fe80::/10", "ff00::/8")
	slices.Sort(out)
	return slices.Compact(out)
}

func familyOf(prefix string) string {
	if strings.Contains(prefix, ":") {
		return "ipv6"
	}
	return "ipv4"
}
func ruleFamily(s RuleSpec) string {
	f := s.Family
	if f == "" {
		if s.BypassService {
			return "ipv4"
		}
		f = familyOf(s.Destination)
	}
	if f != "ipv4" && f != "ipv6" || !s.BypassService && f != familyOf(s.Destination) {
		return ""
	}
	return f
}
