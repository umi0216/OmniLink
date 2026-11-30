package app

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"

	"stunturn/internal/platform/network"
)

type meshAttachment struct {
	Interface string   `json:"interface"`
	Prefixes  []string `json:"prefixes"`
}

type meshLANReturn struct {
	Interface string   `json:"interface"`
	Targets   []string `json:"targets"`
	Via       []string `json:"via"`
	Verified  bool     `json:"verified"`
}

// These are explicit return-route requirements for the LAN operator, not an
// observation of the LAN router. No remote host is scanned or reconfigured.
func meshLANReturns(r network.Request) []meshLANReturn {
	var out []meshLANReturn
	for _, res := range r.Resources {
		if res.Kind != network.Forwarding {
			continue
		}
		var s network.ForwardingSpec
		if json.Unmarshal(res.Spec, &s) != nil {
			continue
		}
		v := meshLANReturn{Interface: s.Interface, Targets: []string{}, Via: []string{}}
		if i, err := net.InterfaceByName(s.Interface); err == nil {
			addresses, _ := i.Addrs()
			for _, a := range addresses {
				p, err := netip.ParsePrefix(a.String())
				if err == nil && !p.Addr().IsLinkLocalUnicast() && p.Addr().Is6() == (s.Family == "ipv6") {
					v.Via = append(v.Via, p.Addr().String())
				}
			}
		}
		for _, res := range r.Resources {
			if res.Kind != network.Route {
				continue
			}
			var routes network.RouteSpec
			if json.Unmarshal(res.Spec, &routes) != nil {
				continue
			}
			for _, route := range routes.Routes {
				p, err := netip.ParsePrefix(route.Destination)
				if err == nil && route.Interface == s.Overlay && !route.Blackhole && p.Addr().Is6() == (s.Family == "ipv6") {
					v.Targets = append(v.Targets, route.Destination)
				}
			}
		}
		out = append(out, v)
	}
	return out
}

func validateMeshAttachments(c meshConfig, owned []string) error {
	if len(c.Attachments) > 16 || len(c.Attachments) > 0 && !c.Forward {
		return errors.New("子网接入需要开启转发，最多 16 个接口")
	}
	seen := map[string]bool{}
	var scopes []netip.Prefix
	for _, a := range c.Attachments {
		if len(a.Interface) == 0 || len(a.Interface) > 15 || a.Interface == "lo" || a.Interface == "all" || a.Interface == "default" || strings.HasPrefix(a.Interface, "ol-") || strings.ContainsAny(a.Interface, "/\\\x00\n\r\t ") || seen[a.Interface] || len(a.Prefixes) == 0 || len(a.Prefixes) > 64 {
			return errors.New("子网接口配置无效或重复")
		}
		seen[a.Interface] = true
		for _, text := range a.Prefixes {
			p, err := netip.ParsePrefix(text)
			if err != nil || p != p.Masked() || p.String() != text {
				return errors.New("子网需要规范 CIDR")
			}
			allowed := false
			for _, text := range owned {
				q, _ := netip.ParsePrefix(text)
				if q.Addr().BitLen() == p.Addr().BitLen() && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
					allowed = true
				}
			}
			if !allowed {
				return errors.New("子网超出本节点有效地址归属")
			}
			for _, other := range scopes {
				if p.Overlaps(other) {
					return errors.New("子网接入范围重叠")
				}
			}
			for _, address := range c.Addresses {
				v, _ := netip.ParsePrefix(address)
				if p.Contains(v.Addr()) {
					return errors.New("子网接入与虚拟接口地址应分离")
				}
			}
			scopes = append(scopes, p)
		}
	}
	return nil
}

// Only currently authorized local scope reaches the privileged manager. Merely
// declaring a larger LAN does not broaden an existing Grant or its kernel ACL.
func meshForwardingResources(c meshConfig, g network.GuardSpec) []network.Resource {
	var out []network.Resource
	for _, attachment := range c.Attachments {
		for _, family := range []string{"ipv4", "ipv6"} {
			selected := map[string]bool{}
			for _, text := range attachment.Prefixes {
				p, _ := netip.ParsePrefix(text)
				if p.Addr().Is6() != (family == "ipv6") {
					continue
				}
				for _, policy := range network.GuardPolicies(g) {
					local := policy.Sources
					if policy.Direction == "provider" {
						local = policy.Destinations
					}
					for _, text := range local {
						q, _ := netip.ParsePrefix(text)
						if !p.Overlaps(q) {
							continue
						}
						intersection := p
						if q.Bits() > p.Bits() {
							intersection = q
						}
						selected[intersection.String()] = true
					}
				}
			}
			if len(selected) == 0 {
				continue
			}
			prefixes := make([]string, 0, len(selected))
			for p := range selected {
				prefixes = append(prefixes, p)
			}
			sort.Strings(prefixes)
			s := network.ForwardingSpec{Interface: attachment.Interface, Overlay: c.Interface, Family: family, Prefixes: prefixes}
			b, _ := json.Marshal(s)
			out = append(out, network.Resource{Kind: network.Forwarding, ID: "site-" + attachment.Interface + "-" + family, Spec: b})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
