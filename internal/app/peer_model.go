package app

import (
	"errors"
	"net"
	"strconv"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/egress"
	"stunturn/internal/model"
)

type TCPService = model.Service

type PeerRule struct {
	Transit       *packetRouteSegment          `json:"packet_route_segment,omitempty"`
	FrameSources  *model.FrameSourcePolicy     `json:"frame_sources,omitempty"`
	FrameTargets  *model.FrameSourcePolicy     `json:"frame_targets,omitempty"`
	Targets       *model.SourcePolicy          `json:"targets,omitempty"`
	Sources       *model.SourcePolicy          `json:"sources,omitempty"`
	ResourceGrant *model.AccessGrant           `json:"resource_grant,omitempty"`
	Binding       *model.ResourceRef           `json:"binding,omitempty"`
	Access        *model.AccessSpec            `json:"access,omitempty"`
	ServicePolicy *model.Service               `json:"service_policy,omitempty"`
	Execution     *connectivity.CapabilityPlan `json:"execution,omitempty"`
	Protocol      string                       `json:"protocol,omitempty"`
	ID            string                       `json:"id"`
	Name          string                       `json:"name"`
	Provider      string                       `json:"provider"`
	Consumer      string                       `json:"consumer"`
	Service       string                       `json:"service"`
	Listen        string                       `json:"listen"`
	Mode          string                       `json:"mode"`
	Enabled       bool                         `json:"enabled"`
	Revision      string                       `json:"revision"`
}
type PeerStatus struct {
	Execution  *connectivity.CapabilityPlan `json:"execution,omitempty"`
	Negotiated bool                         `json:"negotiated,omitempty"`
	Name       string                       `json:"name,omitempty"`
	Listen     string                       `json:"listen,omitempty"`
	Role       string                       `json:"role,omitempty"`
	Rule       string                       `json:"rule"`
	Revision   string                       `json:"revision"`
	State      string                       `json:"state"`
	Error      string                       `json:"error,omitempty"`
	Path       *connectivity.Path           `json:"path,omitempty"`
	RTT        float64                      `json:"rtt_ms,omitempty"`
	Active     int64                        `json:"active"`
	Updated    time.Time                    `json:"updated"`
}
type peerReport struct {
	PacketRouting         *packetRoutingReport               `json:"packet_routing,omitempty"`
	AddressFences         []addressFenceAck                  `json:"address_fences,omitempty"`
	Bindings              []model.AccessBinding              `json:"bindings,omitempty"`
	ExecutionCapabilities []connectivity.ExecutionCapability `json:"execution_capabilities,omitempty"`
	IngressPeers          []PeerRule                         `json:"ingress_peers,omitempty"`
	Features              []string                           `json:"features,omitempty"`
	Services              []TCPService                       `json:"services"`
	Statuses              []PeerStatus                       `json:"statuses"`
}
type peerAssignments struct {
	Resources  *resourceState `json:"resources,omitempty"`
	Rules      []PeerRule     `json:"rules"`
	Revision   uint64         `json:"revision,omitempty"`
	IssuedAt   time.Time      `json:"issued_at,omitempty"`
	ValidUntil time.Time      `json:"valid_until,omitempty"`
}

func validateTCPService(s TCPService) error {
	if _, err := model.NormalizeLegacyService("", "", s); err != nil {
		return err
	}
	if s.Kind == "network" || s.Kind == "frame" || s.Kind == "private-http" {
		return nil
	}
	if s.Kind == "network-exit" {
		return egress.ValidateNetwork(s)
	}
	if s.Kind == "exit" {
		return egress.Validate(s)
	}
	if s.Kind != "" && s.Kind != "tcp" {
		return errors.New("未知服务类型")
	}
	if len(s.Hosts) != 0 || len(s.Ports) != 0 {
		return errors.New("固定服务不能包含出口策略")
	}
	host, port, err := net.SplitHostPort(s.Target)
	ip := net.ParseIP(host)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || n < 1 || n > 65535 || ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || ip.IsUnspecified() || len(s.Name) == 0 || len(s.Name) > 100 || len(s.ID) > 64 {
		return errors.New("服务需要名称和明确的内网或回环 IP:端口，不支持主机名")
	}
	return nil
}
func validatePeerRule(p PeerRule, nodes []EnrolledNode) error {
	if p.Protocol != "" && p.Protocol != "tcp" && p.Protocol != "http" && p.Protocol != "socks5" && p.Protocol != "ip" && p.Protocol != "udp" && p.Protocol != "udp-fixed" && p.Protocol != "route" && p.Protocol != "ethernet" {
		return errors.New("不支持的访问协议")
	}
	known := map[string]bool{}
	for _, n := range nodes {
		known[n.ID] = true
	}
	host, port, err := net.SplitHostPort(p.Listen)
	n, e := strconv.Atoi(port)
	if p.Protocol != "route" && p.Protocol != "ethernet" && (err != nil || e != nil || n < 1024 || n > 65535 || (host != "127.0.0.1" && host != "::1")) {
		return errors.New("本地入口必须是 127.0.0.1 或 [::1]，端口为 1024–65535")
	}
	if !known[p.Provider] || !known[p.Consumer] || p.Provider == p.Consumer || p.Service == "" || len(p.Name) == 0 || len(p.Name) > 100 || !connectivity.ValidMode(p.Mode) {
		return errors.New("请选择不同的已注册节点、共享服务和有效路径策略")
	}
	return nil
}

func peerRole(rule PeerRule, node string) string {
	if rule.Provider == node {
		return "provider"
	}
	return "consumer"
}
