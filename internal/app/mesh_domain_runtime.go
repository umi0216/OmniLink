package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"stunturn/internal/platform/netdomain"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"time"
)

func (m *ClientManager) findManagedDomain(ctx context.Context, c meshConfig) (*netns.Ref, error) {
	var list struct {
		Domains []struct {
			Reference netns.Ref `json:"reference"`
		} `json:"domains"`
	}
	if err := netdomain.Manage(ctx, m.config.NetworkSocket, "list", nil, &list); err != nil {
		return nil, err
	}
	scope := m.meshDomainScope(c)
	for _, entry := range list.Domains {
		if entry.Reference.Scope == scope {
			ref := entry.Reference
			return &ref, nil
		}
	}
	return nil, nil
}

// Runtime creation is driven by a current authoritative address scope. Losing
// the coordinator cannot invent a namespace's identity or revive expired ACLs.
func (m *ClientManager) ensureMeshDomain(ctx context.Context, c meshConfig) (*netns.Ref, error) {
	if !c.Isolated {
		return nil, nil
	}
	if !c.Enabled {
		return m.findManagedDomain(ctx, c)
	}
	m.bindings.mu.Lock()
	valid := m.bindings.lease.Valid(time.Now())
	err := validateMeshConfig(c, m.bindings.view, m.snapshot().NodeID, time.Now())
	m.bindings.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, errors.New("隔离网络授权缓存失效")
	}
	var ref netns.Ref
	scope := m.meshDomainScope(c)
	if err = netdomain.Manage(ctx, m.config.NetworkSocket, "create", scope, &ref); err != nil {
		return nil, err
	}
	if ref.Validate() != nil || ref.Scope != scope {
		return nil, errors.New("隔离网络返回了错误的实例")
	}
	return &ref, nil
}
func (m *ClientManager) meshRuntimeHelper(ctx context.Context, n *nativeMesh, action string, input, output any) error {
	if !n.config().Isolated {
		return m.meshHelper(ctx, action, input, output)
	}
	ref := n.domainRef()
	if ref == nil {
		if action == "status" {
			if output != nil {
				return json.Unmarshal([]byte(`{"transactions":[],"capabilities":[]}`), output)
			}
			return nil
		}
		return errors.New("隔离网络执行环境尚未建立")
	}
	return (netdomain.Client{Socket: m.config.NetworkSocket, Reference: *ref, ViaManager: true}).Call(ctx, action, input, output)
}
func (m *ClientManager) meshDomainDNS(ctx context.Context, n *nativeMesh, c meshConfig, active network.Status, until time.Time) {
	names := map[string][]netip.Addr{}
	if c.DNS != "" {
		for name, addresses := range m.meshNamesFor(c) {
			for _, text := range addresses {
				if ip, err := netip.ParseAddr(text); err == nil {
					names[name] = append(names[name], ip)
				}
			}
		}
	}
	err := m.meshRuntimeHelper(ctx, n, "dns", netdomain.DNSUpdate{TransactionRef: network.TransactionRef{Owner: active.Owner, Transaction: active.Transaction}, Address: c.DNS, Until: until, Names: names}, nil)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dnsError = ""
	if err != nil {
		n.dnsError = err.Error()
	}
}
