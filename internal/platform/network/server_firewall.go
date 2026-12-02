package network

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ServerFirewallPolicy is host filtering, separate from Mesh authorization and
// LAN zones. It owns one table and never imports another firewall's rules.
type ServerFirewallPolicy struct {
	Enabled bool                 `json:"enabled"`
	Input   string               `json:"input"`
	Output  string               `json:"output"`
	Forward string               `json:"forward"`
	Rules   []ServerFirewallRule `json:"rules"`
}
type ServerFirewallRule struct {
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	Enabled      bool     `json:"enabled"`
	Direction    string   `json:"direction"`
	Family       string   `json:"family"`
	Protocol     string   `json:"protocol"`
	Source       string   `json:"source,omitempty"`
	Destination  string   `json:"destination,omitempty"`
	InInterface  string   `json:"in_interface,omitempty"`
	OutInterface string   `json:"out_interface,omitempty"`
	Ports        []string `json:"ports,omitempty"`
	Action       string   `json:"action"`
}
type ServerFirewallDraft struct {
	Revision uint64               `json:"revision"`
	Policy   ServerFirewallPolicy `json:"policy"`
}
type ServerFirewallPlan struct {
	ServerFirewallDraft
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}
type ServerFirewallVersion struct {
	Policy ServerFirewallPolicy `json:"policy"`
	Token  string               `json:"token"`
}
type ServerFirewallPending struct {
	Next     ServerFirewallVersion `json:"next"`
	PlanID   string                `json:"plan_id"`
	Deadline time.Time             `json:"deadline"`
}
type ServerFirewallStatus struct {
	Available bool                   `json:"available"`
	Revision  uint64                 `json:"revision"`
	Policy    ServerFirewallPolicy   `json:"policy"`
	Pending   *ServerFirewallPending `json:"pending,omitempty"`
	Error     string                 `json:"error,omitempty"`
}

var serverRuleID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func defaultServerFirewall() ServerFirewallPolicy {
	return ServerFirewallPolicy{Input: "accept", Output: "accept", Forward: "accept", Rules: []ServerFirewallRule{}}
}
func serverPort(s string) (int, int, error) {
	parts := strings.Split(s, "-")
	if len(parts) > 2 {
		return 0, 0, errors.New("端口格式应为 443 或 8000-8100")
	}
	lo, e := strconv.Atoi(parts[0])
	if e != nil || lo < 1 || lo > 65535 || strconv.Itoa(lo) != parts[0] {
		return 0, 0, errors.New("端口须在 1–65535 之间")
	}
	hi := lo
	if len(parts) == 2 {
		hi, e = strconv.Atoi(parts[1])
		if e != nil || hi <= lo || hi > 65535 || strconv.Itoa(hi) != parts[1] {
			return 0, 0, errors.New("端口范围无效")
		}
	}
	return lo, hi, nil
}
func ValidateServerFirewall(p ServerFirewallPolicy) error {
	for _, a := range []string{p.Input, p.Output, p.Forward} {
		if !slices.Contains([]string{"accept", "drop"}, a) {
			return errors.New("默认动作须为允许或丢弃")
		}
	}
	if len(p.Rules) > 128 {
		return errors.New("最多 128 条本机规则")
	}
	ids := map[string]bool{}
	for _, r := range p.Rules {
		if !serverRuleID.MatchString(r.ID) || ids[r.ID] || len(r.Name) > 128 {
			return errors.New("规则标识重复或名称过长")
		}
		ids[r.ID] = true
		if !slices.Contains([]string{"input", "output", "forward"}, r.Direction) || !slices.Contains([]string{"any", "ipv4", "ipv6"}, r.Family) || !slices.Contains([]string{"any", "tcp", "udp", "icmp"}, r.Protocol) || !slices.Contains([]string{"accept", "drop", "reject"}, r.Action) {
			return errors.New("规则方向、地址族、协议或动作无效")
		}
		if r.Direction == "input" && r.OutInterface != "" || r.Direction == "output" && r.InInterface != "" {
			return errors.New("接口方向与规则方向不符")
		}
		for _, i := range []string{r.InInterface, r.OutInterface} {
			if i != "" && !deviceName.MatchString(i) {
				return errors.New("接口名称无效")
			}
		}
		for _, text := range []string{r.Source, r.Destination} {
			if text != "" {
				p, e := netip.ParsePrefix(text)
				if e != nil || p != p.Masked() || p.String() != text || p.Addr().Is4In6() || r.Family == "any" || p.Addr().Is4() != (r.Family == "ipv4") {
					return errors.New("网段须规范填写，并选择对应的 IPv4 或 IPv6")
				}
			}
		}
		if len(r.Ports) > 32 || len(r.Ports) > 0 && r.Protocol != "tcp" && r.Protocol != "udp" {
			return errors.New("端口仅适用于 TCP/UDP，最多 32 项")
		}
		ranges := [][2]int{}
		for _, text := range r.Ports {
			lo, hi, e := serverPort(text)
			if e != nil {
				return e
			}
			for _, v := range ranges {
				if lo <= v[1] && hi >= v[0] {
					return fmt.Errorf("端口重复或范围重叠：%s", text)
				}
			}
			ranges = append(ranges, [2]int{lo, hi})
		}
	}
	return nil
}
