package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"

	"stunturn/internal/platform/network"
)

func (m *ClientManager) checkMeshSiteCapabilities(ctx context.Context, c meshConfig) error {
	if len(c.Attachments) == 0 {
		return nil
	}
	var status struct {
		Capabilities []network.Capability `json:"capabilities"`
	}
	if err := m.meshHelper(ctx, "status", nil, &status); err != nil {
		return err
	}
	available := map[network.Kind]bool{}
	for _, capability := range status.Capabilities {
		available[capability.Kind] = capability.Available
	}
	if !available[network.Forwarding] {
		return errors.New("网络助手未启用子网转发")
	}
	for _, attachment := range c.Attachments {
		if attachment.AddressMode == "masquerade" && !available[network.NAT] {
			return errors.New("网络助手未启用子网 NAT")
		}
	}
	return nil
}

type meshAttachment struct {
	Interface   string   `json:"interface"`
	Prefixes    []string `json:"prefixes"`
	AddressMode string   `json:"address_mode,omitempty"`
}

type meshLANReturn struct {
	Interface   string   `json:"interface"`
	Targets     []string `json:"targets"`
	Via         []string `json:"via"`
	Verified    bool     `json:"verified"`
	AddressMode string   `json:"address_mode"`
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
		v := meshLANReturn{Interface: s.Interface, Targets: []string{}, Via: []string{}, AddressMode: "preserve"}
		for _, resource := range r.Resources {
			if resource.Kind != network.NAT {
				continue
			}
			var nat network.NATSpec
			if json.Unmarshal(resource.Spec, &nat) == nil && nat.Interface == s.Interface && nat.Overlay == s.Overlay && nat.Family == s.Family {
				v.AddressMode = nat.Mode
			}
		}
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
		if a.AddressMode != "" && a.AddressMode != "preserve" && a.AddressMode != "masquerade" {
			return errors.New("不支持的子网地址策略")
		}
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

// NAT remains a separate resource. Only provider policies intersecting this
// explicitly selected LAN are translated; consumer source scope is untouched.
func meshNATResources(c meshConfig, g network.GuardSpec) []network.Resource {
	var out []network.Resource
	for _, attachment := range c.Attachments {
		if attachment.AddressMode != "masquerade" {
			continue
		}
		for _, family := range []string{"ipv4", "ipv6"} {
			s := network.NATSpec{Mode: "masquerade", Interface: attachment.Interface, Overlay: c.Interface, Family: family}
			for _, policy := range network.GuardPolicies(g) {
				if policy.Direction != "provider" {
					continue
				}
				p := network.GuardSpec{Direction: "provider", Networks: policy.Networks, Ports: policy.Ports}
				for _, text := range policy.Sources {
					prefix, err := netip.ParsePrefix(text)
					if err == nil && prefix.Addr().Is6() == (family == "ipv6") {
						p.Sources = append(p.Sources, text)
					}
				}
				selected := map[string]bool{}
				for _, text := range policy.Destinations {
					dst, err := netip.ParsePrefix(text)
					if err != nil || dst.Addr().Is6() != (family == "ipv6") {
						continue
					}
					for _, text := range attachment.Prefixes {
						lan, err := netip.ParsePrefix(text)
						if err != nil || !lan.Overlaps(dst) {
							continue
						}
						intersection := dst
						if lan.Bits() > dst.Bits() {
							intersection = lan
						}
						selected[intersection.String()] = true
					}
				}
				for text := range selected {
					p.Destinations = append(p.Destinations, text)
				}
				sort.Strings(p.Destinations)
				if len(p.Sources) > 0 && len(p.Destinations) > 0 {
					s.Policies = append(s.Policies, p)
				}
			}
			if len(s.Policies) == 0 {
				continue
			}
			b, _ := json.Marshal(s)
			out = append(out, network.Resource{Kind: network.NAT, ID: "nat-" + attachment.Interface + "-" + family, Spec: b})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
