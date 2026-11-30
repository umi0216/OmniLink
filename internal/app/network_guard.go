package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"stunturn/internal/egress"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
)

// prepareKernelGuard derives the immutable ACL from current authority, never
// from browser-supplied source ranges, ports or timeout values. Apply and every
// renewal re-derive it, so stale previews cannot silently broaden access.
func (m *ClientManager) prepareKernelGuard(r network.Request, fill bool) (network.Request, time.Time, error) {
	if r.Capture != nil && !r.KernelGuard {
		return r, time.Time{}, errors.New("默认出口必须启用内核守卫")
	}
	if !r.KernelGuard {
		if network.GuardResources(r.Resources) {
			return r, time.Time{}, errors.New("内核守卫需要显式启用")
		}
		return r, time.Time{}, nil
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	now := time.Now()
	remaining := m.bindings.lease.Remaining(now)
	if m.bindings.view == nil || remaining <= 0 {
		return r, time.Time{}, errors.New("接入授权已失效")
	}
	var b model.AccessBinding
	found := false
	for _, candidate := range m.bindings.disk.Bindings {
		if candidate.Ref.ID == r.Owner.Binding && candidate.Ref.Revision == r.Revision && candidate.Ref.Network == r.Owner.Network && candidate.Consumer == r.Owner.Node && candidate.Enabled {
			b = candidate
			found = true
			break
		}
	}
	if !found {
		return r, time.Time{}, errors.New("包接入不可用")
	}
	rule, e := resourceRule(m.bindings.view, b)
	if e != nil {
		return r, time.Time{}, e
	}
	if b.Access.Mode == "dns" {
		if e = validateDNSBindingRequest(r, b); e != nil {
			return r, time.Time{}, e
		}
		return r, now.Add(min(remaining, network.MaxGuardLease)), nil
	}
	if b.Access.Mode != "packet-listener" || rule.Sources == nil {
		return r, time.Time{}, errors.New("内核守卫需要获准的包接入")
	}
	service, _ := m.bindings.view.service(rule.ResourceGrant.Service)
	policy := service.Definition.Exit
	if policy == nil || !slices.Contains(policy.Hosts, "*") {
		return r, time.Time{}, errors.New("当前内核守卫需要 IP 目标出口；不转换域名策略")
	}
	until := now.Add(min(remaining, network.MaxGuardLease))
	if rule.Sources.ExpiresAt.Before(until) {
		until = rule.Sources.ExpiresAt
	}
	var interfaces []network.Resource
	var rest []network.Resource
	var supplied []network.Resource
	for _, resource := range r.Resources {
		switch resource.Kind {
		case network.TUN:
			interfaces = append(interfaces, resource)
		case network.Route, network.Rule:
			rest = append(rest, resource)
		case network.Firewall:
			supplied = append(supplied, resource)
		default:
			return r, time.Time{}, errors.New("内核守卫仅支持受管 TUN")
		}
	}
	if len(interfaces) == 0 {
		return r, time.Time{}, errors.New("缺少受管 TUN")
	}
	var generated []network.Resource
	for _, resource := range interfaces {
		var iface network.InterfaceSpec
		if json.Unmarshal(resource.Spec, &iface) != nil {
			return r, time.Time{}, errors.New("网卡配置无效")
		}
		destinations := []string{}
		for _, res := range rest {
			if res.Kind != network.Route {
				continue
			}
			var routes network.RouteSpec
			if json.Unmarshal(res.Spec, &routes) != nil {
				return r, time.Time{}, errors.New("路由配置无效")
			}
			for _, route := range routes.Routes {
				if route.Interface != iface.Name || route.Blackhole {
					continue
				}
				p, err := netip.ParsePrefix(route.Destination)
				if err != nil || policy.PublicOnly && !egress.PublicPrefix(p) && !(r.Capture != nil && p.Bits() == 0) {
					return r, time.Time{}, errors.New("内核守卫目标网段超出出口公网范围")
				}
				destinations = append(destinations, route.Destination)
			}
		}
		sort.Strings(destinations)
		destinations = slices.Compact(destinations)
		sources := slices.Clone(rule.Sources.Prefixes)
		sort.Strings(sources)
		networks := slices.Clone(rule.Execution.Pipeline.Networks)
		sort.Strings(networks)
		ports := slices.Clone(policy.Ports.Values)
		slices.Sort(ports)
		ports = slices.Compact(ports)
		guard := network.GuardSpec{Capture: r.Capture, PublicOnly: r.Capture != nil && policy.PublicOnly, Interface: iface.Name, Sources: sources, Destinations: destinations, Networks: networks, Ports: ports}
		if err := network.ValidateGuard(guard); err != nil {
			return r, time.Time{}, err
		}
		spec, _ := json.Marshal(guard)
		generated = append(generated, network.Resource{Kind: network.Firewall, ID: "guard-" + iface.Name, Spec: spec})
	}
	if fill {
		if len(supplied) > 0 {
			return r, time.Time{}, errors.New("内核策略由有效授权生成，不能手工填写")
		}
	} else {
		if model.Digest(supplied) != model.Digest(generated) {
			return r, time.Time{}, errors.New("内核策略与当前授权不符，请重新预览")
		}
	}
	r.Resources = append(append(interfaces, generated...), rest...)
	return r, until, nil
}
func (m *ClientManager) renewNetworkGuard(ctx context.Context, s network.Status) error {
	// These reserved transaction namespaces belong to independent executors.
	// Their aggregate policy is not a packet-listener Binding. In particular,
	// failure to find such a Binding must never revoke another executor's lease.
	// Keep this boundary here so every caller uses the same ownership rule.
	if strings.HasPrefix(s.Owner.Binding, "mesh-") || strings.HasPrefix(s.Owner.Binding, "frame-") {
		return nil
	}
	if !network.GuardResources(s.Owned) {
		return nil
	}
	r := network.Request{Selection: s.Selection, KernelGuard: true, Owner: s.Owner, Revision: s.AppliedRevision, Resources: s.Owned}
	for _, res := range s.Owned {
		if res.Kind == network.Firewall {
			g, _ := network.DecodeGuard(res)
			if g.Capture != nil {
				r.Capture = g.Capture
			}
		}
	}
	_, until, err := m.prepareKernelGuard(r, false)
	if err != nil {
		until = time.Time{}
	}
	payload, _ := json.Marshal(network.GuardLease{TransactionRef: network.TransactionRef{Owner: s.Owner, Transaction: s.Transaction}, Until: until})
	code, _, renewErr := network.Forward(ctx, m.config.NetworkSocket, "POST", "lease", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	if renewErr != nil {
		return renewErr
	}
	if code != 200 {
		return errors.New("内核许可续期失败")
	}
	return nil
}
