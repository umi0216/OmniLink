package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/storage"
	"time"
)

var errFramePeers = errors.New("等待已授权二层对端")

func frameBindingID(network, node string, grant model.ResourceRef) string {
	return resourceRefID(network, "frame-auto", node+"\x00"+model.Digest(grant))
}
func frameBinding(g model.AccessGrant, node string, path string) model.AccessBinding {
	b := model.AccessBinding{Schema: 1, Ref: model.ResourceRef{Network: g.Ref.Network, ID: frameBindingID(g.Ref.Network, node, g.Ref)}, Name: "L2", Grant: g.Ref, Consumer: node, Enabled: true, Profile: connectivity.FrameQUICProfile, PathPolicy: path, Access: model.AccessSpec{Mode: "frame", Protocol: "ethernet", Networks: slices.Clone(g.Scope.Networks), Families: slices.Clone(g.Scope.Families)}}
	b.Ref.Revision = model.Digest([]any{b.Grant, b.Access, b.Profile, b.PathPolicy})
	return b
}
func (m *ClientManager) frameBindings(configs []frameConfig) error {
	s := m.bindings
	node := m.snapshot().NodeID
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.view == nil || !s.lease.Valid(time.Now()) {
		return errors.New("等待二层授权")
	}
	wanted := map[string]model.AccessBinding{}
	for _, c := range configs {
		if !c.Enabled || !c.AutoConnect {
			continue
		}
		for _, g := range s.view.Grants {
			if !g.Enabled || g.Consumer != node || g.FrameSources == nil || g.Scope == nil || g.FrameSources.Domain != c.Ownership.Domain {
				continue
			}
			b := frameBinding(g, node, c.Path)
			b.Access.Networks = slices.DeleteFunc(b.Access.Networks, func(v string) bool { return !slices.Contains(c.Networks, v) })
			b.Access.Families = slices.DeleteFunc(b.Access.Families, func(v string) bool { return !slices.Contains(c.Families, v) })
			b.Ref.Revision = model.Digest([]any{b.Grant, b.Access, b.Profile, b.PathPolicy})

			p, e := resourceRule(s.view, b)
			if e == nil && frameLocalScope(c, p, node) == nil {
				wanted[b.Ref.ID] = b
			}
		}
	}
	next := s.disk
	next.Bindings = nil
	for _, b := range s.disk.Bindings {
		if b.Access.Mode == "frame" && b.Ref.ID == frameBindingID(b.Ref.Network, node, b.Grant) {
			continue
		}
		next.Bindings = append(next.Bindings, b)
		if b.Enabled && b.Access.Mode == "frame" {
			delete(wanted, frameBindingID(b.Ref.Network, node, b.Grant))
		}
	}
	ids := make([]string, 0, len(wanted))
	for id := range wanted {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		next.Bindings = append(next.Bindings, wanted[id])
	}
	if len(next.Bindings) > 16 {
		return errors.New("二层接入超出本机容量")
	}
	if model.Digest(next.Bindings) == model.Digest(s.disk.Bindings) {
		return nil
	}
	next.Schema = 1
	next.Network = s.view.Network
	next.Consumer = node
	if e := storage.WriteJSON(s.path, next); e != nil {
		return e
	}
	s.disk = next
	select {
	case m.peering.wake <- struct{}{}:
	default:
	}
	return nil
}
func (m *ClientManager) framePolicySnapshot(c frameConfig) (model.FrameSourcePolicy, []PeerRule, time.Time, error) {
	node, now := m.snapshot().NodeID, time.Now()
	m.peering.mu.Lock()
	local := slices.Clone(m.peering.services)
	m.peering.mu.Unlock()
	s := m.bindings
	s.mu.Lock()
	defer s.mu.Unlock()
	own, e := validateFrameConfig(c, s.view, node, now)
	if e != nil {
		return own, nil, time.Time{}, e
	}
	if !s.lease.Valid(now) {
		return own, nil, time.Time{}, errors.New("二层授权已失效")
	}
	until := now.Add(min(s.lease.Remaining(now), network.MaxGuardLease))
	if own.ExpiresAt.Before(until) {
		until = own.ExpiresAt
	}
	var rules []PeerRule
	appendBinding := func(b model.AccessBinding) {
		if !b.Enabled || b.Access.Mode != "frame" {
			return
		}
		p, e := resourceRule(s.view, b)
		if e == nil && frameLocalScope(c, p, node) == nil {
			rules = append(rules, p)
			for _, end := range []time.Time{p.FrameSources.ExpiresAt, p.FrameTargets.ExpiresAt} {
				if end.Before(until) {
					until = end
				}
			}
		}
	}
	for _, b := range s.disk.Bindings {
		if b.Consumer == node {
			appendBinding(b)
		}
	}
	for _, g := range s.view.Grants {
		if !g.Enabled || g.Provider != node || g.FrameSources == nil || g.Scope == nil {
			continue
		}
		service, ok := s.view.service(g.Service)
		if !ok || service.Revoked || service.Definition.Frame == nil {
			continue
		}
		declared := false
		for _, v := range local {
			if v.ID != service.Local.ID || !v.Enabled || !m.serviceEnabled(v) {
				continue
			}
			def, e := publishedDefinition(s.view.Network, node, v)
			if e == nil && def.Ref == service.Definition.Ref {
				declared = true
				break
			}
		}
		if declared {
			appendBinding(frameBinding(g, g.Consumer, "auto"))
		}
	}
	return own, rules, until, nil
}
func frameOwner(c frameConfig, node string) network.Owner {
	return network.Owner{Network: c.Ownership.Domain.Network, Node: node, Binding: "frame-" + c.Ownership.Domain.ID}
}
func (m *ClientManager) frameRequest(c frameConfig) (network.Request, time.Time, error) {
	own, rules, until, e := m.framePolicySnapshot(c)
	r := network.Request{Mesh: true, KernelGuard: true, Owner: frameOwner(c, m.snapshot().NodeID)}
	if e != nil {
		return r, until, e
	}
	encode := func(k network.Kind, id string, v any) network.Resource {
		b, _ := json.Marshal(v)
		return network.Resource{Kind: k, ID: id, Spec: b}
	}
	macs := map[string]bool{}
	destinations := map[string]bool{}
	for _, p := range rules {
		other := p.FrameTargets
		if p.Provider == m.snapshot().NodeID {
			other = p.FrameSources
		}
		for _, src := range other.Sources {
			macs[src.Allocation.MAC] = true
			for _, prefix := range src.IPs.Prefixes {
				address, _ := netip.ParsePrefix(prefix)
				family := "ipv4"
				if address.Addr().Is6() {
					family = "ipv6"
				}
				if slices.Contains(p.Execution.Pipeline.Families, family) {
					destinations[prefix] = true
				}
			}
		}
	}
	if len(macs) == 0 {
		return r, until, errFramePeers
	}
	peers := make([]string, 0, len(macs))
	for mac := range macs {
		peers = append(peers, mac)
	}
	sort.Strings(peers)
	iface := network.InterfaceSpec{Name: c.Interface, MTU: 1280, MAC: own.Sources[0].Allocation.MAC, Addresses: c.Addresses}
	r.Resources = append(r.Resources, encode(network.TAP, "interface", iface), encode(network.Firewall, "frame-gate", network.GuardSpec{Interface: c.Interface, Frame: &network.FrameGate{LocalMAC: iface.MAC, RemoteMACs: peers}}))
	prefixes := make([]string, 0, len(destinations))
	for prefix := range destinations {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	routes := network.RouteSpec{Table: c.Table}
	var selectors []network.Resource
	for i, value := range prefixes {
		prefix, e := netip.ParsePrefix(value)
		if e != nil {
			return r, until, e
		}
		source := ""
		for _, a := range c.Addresses {
			p, _ := netip.ParsePrefix(a)
			if prefix.Contains(p.Addr()) {
				return r, until, errors.New("二层对端地址与本机重叠")
			}
			if source == "" && prefix.Addr().Is6() == p.Addr().Is6() {
				source = p.Addr().String()
			}
		}
		if source == "" {
			return r, until, errors.New("缺少对应地址族的 TAP 地址")
		}
		routes.Routes = append(routes.Routes, network.RouteEntry{Destination: value, Interface: c.Interface, Source: source, Metric: 10}, network.RouteEntry{Destination: value, Blackhole: true, Metric: 32760})
		selectors = append(selectors, encode(network.Rule, fmt.Sprintf("frame-rule-%d", i), network.RuleSpec{Mesh: true, Table: c.Table, Priority: c.Table + i, Destination: value}))
	}
	r.Resources = append(r.Resources, encode(network.Route, "frame-routes", routes))
	r.Resources = append(r.Resources, selectors...)
	r.Revision = model.Digest([]any{r.Owner, r.Resources})
	return r, until, nil
}
