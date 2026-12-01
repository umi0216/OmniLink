package network

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ImportIPTables parses a deliberately bounded filter subset. Nothing is executed.
// An interface selector is mandatory and must name the owned zone. Unsupported
// modules, negation, shell operators and global policy changes are rejected.
func ImportIPTables(text, iface string) ([]HostRule, error) {
	if !hostName.MatchString(iface) || len(text) > 32768 {
		return nil, errors.New("invalid zone interface or oversized rules")
	}
	out := []HostRule{}
	for line, raw := range strings.Split(text, "\n") {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		fail := func() (HostRule, error) {
			return HostRule{}, fmt.Errorf("line %d: unsupported iptables filter syntax", line+1)
		}
		parse := func() (HostRule, error) {
			words := strings.Fields(raw)
			r := HostRule{Family: "ipv4", Protocol: "any"}
			seen := map[string]bool{}
			selected := ""
			if len(words) > 0 && (words[0] == "iptables" || words[0] == "ip6tables") {
				if words[0] == "ip6tables" {
					r.Family = "ipv6"
				}
				words = words[1:]
			}
			for len(words) > 0 {
				if len(words) < 2 {
					return fail()
				}
				k, v := words[0], words[1]
				words = words[2:]
				if seen[k] {
					return fail()
				}
				seen[k] = true
				switch k {
				case "-t":
					if v != "filter" {
						return fail()
					}
				case "-A":
					r.Direction = map[string]string{"INPUT": "input", "OUTPUT": "output", "FORWARD": "forward"}[v]
					if r.Direction == "" {
						return fail()
					}
				case "-i", "-o":
					if selected != "" || v != iface {
						return fail()
					}
					selected = k
					if k == "-i" {
						r.Scope = "ingress"
					} else {
						r.Scope = "egress"
					}
				case "-p":
					r.Protocol = v
					if v == "ipv6-icmp" && r.Family == "ipv6" {
						r.Protocol = "icmp"
					}
				case "-s":
					r.Source = v
				case "-d":
					r.Destination = v
				case "--dport", "--dports":
					if len(r.Ports) > 0 {
						return fail()
					}
					for _, p := range strings.Split(v, ",") {
						n, e := strconv.ParseUint(p, 10, 16)
						if e != nil || n == 0 {
							return fail()
						}
						r.Ports = append(r.Ports, uint16(n))
					}
				case "-m":
					if v != "multiport" && v != "tcp" && v != "udp" {
						return fail()
					}
				case "-j":
					r.Action = strings.ToLower(v)
				default:
					return fail()
				}
			}
			if selected == "" || r.Direction == "" || r.Action == "" || r.Direction == "input" && r.Scope != "ingress" || r.Direction == "output" && r.Scope != "egress" {
				return fail()
			}
			sample := HostSpec{Name: iface, Kind: "bridge", MTU: 1500, Addresses: []string{"192.0.2.1/24"}, Zone: HostZone{Input: "drop", Output: "accept", Forward: "drop", Rules: []HostRule{r}}}
			if e := ValidateHost(sample); e != nil {
				return HostRule{}, fmt.Errorf("line %d: %w", line+1, e)
			}
			return r, nil
		}
		r, e := parse()
		if e != nil {
			return nil, e
		}
		out = append(out, r)
		if len(out) > 64 {
			return nil, errors.New("at most 64 rules")
		}
	}
	return out, nil
}
func ExportIPTables(iface string, rules []HostRule) (string, error) {
	s := HostSpec{Name: iface, Kind: "bridge", MTU: 1500, Addresses: []string{"192.0.2.1/24"}, Zone: HostZone{Input: "drop", Output: "accept", Forward: "drop", Rules: rules}}
	if e := ValidateHost(s); e != nil {
		return "", e
	}
	lines := []string{"# Explicit zone rules only; not a replacement for the host firewall."}
	for _, r := range rules {
		scopes := []string{r.Scope}
		if r.Scope == "" {
			scopes = []string{"ingress"}
			if r.Direction == "output" {
				scopes = []string{"egress"}
			}
			if r.Direction == "forward" {
				scopes = append(scopes, "egress")
			}
		}
		for _, scope := range scopes {
			command := "iptables"
			if r.Family == "ipv6" {
				command = "ip6tables"
			}
			selector := "-i"
			if scope == "egress" {
				selector = "-o"
			}
			words := []string{command, "-A", strings.ToUpper(r.Direction), selector, iface}
			if r.Protocol != "any" {
				p := r.Protocol
				if p == "icmp" && r.Family == "ipv6" {
					p = "ipv6-icmp"
				}
				words = append(words, "-p", p)
			}
			if r.Source != "" {
				words = append(words, "-s", r.Source)
			}
			if r.Destination != "" {
				words = append(words, "-d", r.Destination)
			}
			if len(r.Ports) > 0 {
				ports := []string{}
				for _, p := range r.Ports {
					ports = append(ports, strconv.Itoa(int(p)))
				}
				words = append(words, "-m", "multiport", "--dports", strings.Join(ports, ","))
			}
			words = append(words, "-j", strings.ToUpper(r.Action))
			lines = append(lines, strings.Join(words, " "))
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}
