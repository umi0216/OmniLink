package app

import (
	"errors"
	"net/http"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

type bindingChoice struct {
	Profile      string           `json:"profile,omitempty"`
	ID           string           `json:"id"`
	Label        string           `json:"label"`
	Access       model.AccessSpec `json:"access"`
	Supported    bool             `json:"supported"`
	Configurable bool             `json:"configurable,omitempty"`
	Reason       string           `json:"reason,omitempty"`
}
type packetPathOption struct {
	ID    string   `json:"id"`
	Nodes []string `json:"nodes"`
}
type bindingOffer struct {
	PacketPaths []packetPathOption      `json:"packet_paths,omitempty"`
	Service     model.ServiceDefinition `json:"service"`
	Grant       model.AccessGrant       `json:"grant"`
	Choices     []bindingChoice         `json:"choices"`
}

func bindingChoices(state *resourceState, g model.AccessGrant, consumer string, denial ...func(PeerRule) error) []bindingChoice {
	check := func(p PeerRule, err error) error {
		if err == nil && len(denial) > 0 {
			return denial[0](p)
		}
		return err
	}
	service, ok := state.service(g.Service)
	if !ok {
		return nil
	}
	choices := []bindingChoice{}
	if service.Definition.Frame != nil {
		if g.Scope != nil {
			choices = append(choices, bindingChoice{ID: "frame", Label: "TAP · VXLAN / QUIC", Profile: connectivity.FrameQUICProfile, Access: model.AccessSpec{Mode: "frame", Protocol: "ethernet", Networks: g.Scope.Networks, Families: g.Scope.Families}})
		}
	} else if service.Definition.Network != nil {
		if g.Scope != nil {
			choices = append(choices, bindingChoice{ID: "mesh", Label: "Mesh · 流承载", Access: model.AccessSpec{Mode: "mesh", Protocol: "ip-native", Networks: g.Scope.Networks, Families: g.Scope.Families, Adapters: []string{connectivity.NativePacketAdapter}}})
			choices = append(choices, bindingChoice{ID: "mesh-wireguard", Label: "Mesh · 原生 WireGuard", Profile: connectivity.NativeWireGuardProfile, Access: model.AccessSpec{Mode: "mesh", Protocol: "ip-native", Networks: g.Scope.Networks, Families: g.Scope.Families}})
			choices = append(choices, bindingChoice{ID: "mesh-quic", Label: "Mesh · 原生 QUIC", Profile: connectivity.NativeQUICProfile, Access: model.AccessSpec{Mode: "mesh", Protocol: "ip-native", Networks: g.Scope.Networks, Families: g.Scope.Families}})
			choices = append(choices, bindingChoice{ID: "mesh-ipsec", Label: "Mesh · 原生 IPsec", Profile: connectivity.NativeIPsecProfile, Access: model.AccessSpec{Mode: "mesh", Protocol: "ip-native", Networks: g.Scope.Networks, Families: g.Scope.Families}})
		}
	} else if service.Local.Protocol == "udp" {
		choices = append(choices, bindingChoice{ID: "udp", Label: "UDP 端口", Access: model.AccessSpec{Mode: "port", Protocol: "udp", Listen: "127.0.0.1:18080", Adapters: []string{connectivity.DatagramStreamAdapter}}})
	} else if model.FixedStreamKind(service.Definition.Kind) {
		choices = append(choices, bindingChoice{ID: "tcp", Label: "TCP 端口", Access: model.AccessSpec{Mode: "port", Protocol: "tcp", Listen: "127.0.0.1:18080"}})
	} else {
		families := []string{}
		if g.Scope != nil {
			families = append(families, g.Scope.Families...)
		}
		if g.Scope != nil && includesStrings(g.Scope.Networks, []string{"udp"}) {
			choices = append(choices, bindingChoice{ID: "socks5-udp", Label: "SOCKS5 · UDP", Access: model.AccessSpec{Mode: "proxy", Protocol: "socks5-udp", Listen: "127.0.0.1:18081", Networks: []string{"udp"}, Families: families, Adapters: []string{connectivity.DatagramStreamAdapter}}})
		}
		for _, p := range []string{"http", "socks5"} {
			label := "HTTP 代理"
			if p == "socks5" {
				label = "SOCKS5 代理"
			}
			choices = append(choices, bindingChoice{ID: p, Label: label, Access: model.AccessSpec{Mode: "proxy", Protocol: p, Listen: "127.0.0.1:18080", Networks: []string{"tcp"}, Families: families}})
		}
		choices = append(choices,
			bindingChoice{ID: "packet-tcp", Label: "IP 包 · TCP", Access: model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: "127.0.0.1:18090", Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{connectivity.PacketTCPAdapter}}},
			bindingChoice{ID: "packet-udp", Label: "IP 包 · TCP/UDP", Access: model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: "127.0.0.1:18090", Networks: []string{"tcp", "udp"}, Families: []string{"ipv4"}, Adapters: []string{"ipv4-packet-over-stream-v2"}}})

		for _, fs := range [][]string{{"ipv6"}, {"ipv4", "ipv6"}} {
			id, label := "ipv6", "IPv6"
			if len(fs) == 2 {
				id, label = "dual", "双栈"
			}
			choices = append(choices,
				bindingChoice{ID: "packet-" + id + "-tcp", Label: label + " · TCP", Access: model.AccessSpec{Mode: "packet-listener", Protocol: "ip", Listen: "127.0.0.1:18090", Networks: []string{"tcp"}, Families: fs, Adapters: []string{connectivity.DualStackTCPAdapter}}},
				bindingChoice{ID: "packet-" + id + "-udp", Label: label + " · TCP/UDP", Access: model.AccessSpec{Mode: "packet-listener", Protocol: "ip", Listen: "127.0.0.1:18090", Networks: []string{"tcp", "udp"}, Families: fs, Adapters: []string{connectivity.DualStackPacketAdapter}}})
		}
	}
	for i := range choices {
		if choices[i].Profile == "" {
			choices[i].Profile = connectivity.StreamWireGuardProfile
		}
		b := model.AccessBinding{Schema: 1, Ref: model.ResourceRef{Network: state.Network, ID: security.RandomID(), Revision: security.RandomID()}, Grant: g.Ref, Consumer: consumer, Access: choices[i].Access, Profile: choices[i].Profile, PathPolicy: "auto", Enabled: true}
		p, err := resourceRule(state, b)
		err = check(p, err)
		choices[i].Supported = err == nil
		if err != nil {
			choices[i].Reason = err.Error()
		}
	}
	if service.Definition.Kind == "egress" && service.Definition.Enabled && g.Enabled && g.Scope != nil && includesStrings(g.Scope.Networks, []string{"tcp"}) && g.Limits.ByPayload[model.Stream] > 0 {
		// This is a form template, not a successful capability plan. The actual
		// resolver IP, port and family are checked by the normal preview/save path.

		choices = append(choices, bindingChoice{ID: "dns", Label: "DNS", Configurable: true, Reason: "需要配置解析上游并预览", Access: model.AccessSpec{Mode: "dns", Protocol: "tls", Listen: "127.0.0.1:11053", Networks: []string{"tcp"}}})
	}
	if service.Definition.Kind != "network" && service.Definition.Kind != "frame" {
		original := append([]bindingChoice(nil), choices...)
		for _, profile := range []struct{ id, suffix string }{{connectivity.SSHProfile, "-ssh"}, {connectivity.ShadowsocksProfile, "-ss"}} {
			for _, choice := range original {
				choice.ID += profile.suffix
				choice.Profile = profile.id
				if profile.id == connectivity.SSHProfile && choice.Access.Mode == "dns" {
					choice.Configurable = false
				}
				if !choice.Configurable {
					b := model.AccessBinding{Schema: 1, Ref: model.ResourceRef{Network: state.Network, ID: security.RandomID(), Revision: security.RandomID()}, Grant: g.Ref, Consumer: consumer, Access: choice.Access, Profile: choice.Profile, PathPolicy: "https", Enabled: true}
					p, err := resourceRule(state, b)
					err = check(p, err)
					choice.Supported = err == nil
					choice.Reason = ""
					if err != nil {
						choice.Reason = err.Error()
					}
				}
				choices = append(choices, choice)
			}
		}
	}
	return choices
}
func (m *ClientManager) bindingOptions(w http.ResponseWriter, r *http.Request) {
	identity := m.snapshot()
	s := m.bindings
	s.mu.Lock()
	defer s.mu.Unlock()
	offers := []bindingOffer{}
	valid := s.view != nil && s.lease.Valid(time.Now())
	if s.view != nil {
		for _, g := range s.view.Grants {
			if !g.Enabled || g.Consumer != identity.NodeID || s.knownDenial(PeerRule{ResourceGrant: &g}) != nil {
				continue
			}
			service, ok := s.view.service(g.Service)
			if !ok || service.Revoked {
				continue
			}
			pending := false
			for _, migration := range s.view.Migrations {
				if migration.Binding.Grant == g.Ref && migration.State != "complete" {
					pending = true
				}
			}
			if pending {
				continue
			}
			offer := bindingOffer{Service: service.Definition, Grant: g, Choices: bindingChoices(s.view, g, identity.NodeID, s.knownDenial)}
			for _, path := range g.PacketPaths {
				offer.PacketPaths = append(offer.PacketPaths, packetPathOption{model.Digest(path), path})
			}
			offers = append(offers, offer)
		}
	}
	httpx.Reply(w, 200, map[string]any{"valid": valid, "offers": offers})
}
func (m *ClientManager) planBinding(w http.ResponseWriter, r *http.Request) {
	var input bindingRequest
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	identity := m.snapshot()
	s := m.bindings
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.view == nil || !s.lease.Valid(time.Now()) {
		httpx.Error(w, 409, errors.New("授权缓存已过期"))
		return
	}
	b := input.Binding
	b.Schema = 1
	b.Consumer = identity.NodeID
	b.Ref = model.ResourceRef{Network: b.Grant.Network, ID: security.RandomID(), Revision: security.RandomID()}
	b.Enabled = true
	editing := ""
	if input.Expected != "" {
		for _, old := range s.disk.Bindings {
			if old.Ref == input.Binding.Ref && old.Ref.Revision == input.Expected && old.Consumer == identity.NodeID {
				editing = old.Ref.ID
				break
			}
		}
		if editing == "" {
			httpx.Error(w, 409, errors.New("接入修订已变化，请重新读取"))
			return
		}
	}
	rule, err := s.plan(b)
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	if err = validateDomainBindings(s, b); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	for _, other := range s.disk.Bindings {
		if other.Ref.ID != editing && other.Enabled && model.AccessListenersOverlap(b.Access, other.Access) {
			httpx.Error(w, 409, errors.New("本机入口已占用"))
			return
		}
	}
	httpx.Reply(w, 200, map[string]any{"preview_only": true, "execution": rule.Execution, "access": b.Access, "grant": b.Grant, "network_applied": false, "listener_created": false})
}
func (g *Gateway) resourceStatus(w http.ResponseWriter, r *http.Request) {
	s := g.store.snapshot().Resources
	network := ""
	if g.plane != nil {
		network = g.plane.config.Network
	} else if s != nil {
		network = s.Network
	}
	httpx.Reply(w, 200, map[string]any{"active": s != nil, "enabled": g.config.ResourceContracts, "network": network})
}
