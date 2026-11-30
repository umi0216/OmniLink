package app

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/platform/ipsec"
	"stunturn/internal/platform/network"
	"stunturn/internal/platform/tun"
)

type managedTUN struct {
	Config      tun.Config
	Transaction string
}

// A kernel interface is not an authorization. Only the exact current local
// packet binding may attach to it. Its existing listener still enforces the
// Grant, cached lease and provider policy on the actual traffic.
func managedTUNs(states []network.Status, bindings []model.AccessBinding, node string, authorized bool) map[string]managedTUN {
	desired := map[string]managedTUN{}
	if !authorized {
		return desired
	}
	for _, s := range states {
		if (s.Phase != "pending" && s.Phase != "confirmed") || s.Error != "" || s.Owner.Node != node {
			continue
		}
		for _, b := range bindings {
			if !b.Enabled || b.Consumer != node || s.Owner.Network != b.Ref.Network || s.Owner.Binding != b.Ref.ID || s.AppliedRevision != b.Ref.Revision || b.Access.Mode != "packet-listener" || (b.Access.Protocol != "ipv4" && b.Access.Protocol != "ip") {
				continue
			}
			host, _, err := net.SplitHostPort(b.Access.Listen)
			if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
				continue
			}
			for _, resource := range s.Owned {
				if resource.Kind != network.TUN {
					continue
				}
				var spec network.InterfaceSpec
				if json.Unmarshal(resource.Spec, &spec) != nil {
					continue
				}
				desired[spec.Name] = managedTUN{Config: tun.Config{Interface: spec.Name, Endpoint: b.Access.Listen}, Transaction: s.Transaction}
			}
		}
	}
	return desired
}
func (m *ClientManager) maintainNetwork(ctx context.Context) {
	if m.config.NetworkSocket == "" {
		return
	}
	type worker struct {
		spec   managedTUN
		cancel context.CancelFunc
		done   chan struct{}
	}
	active := map[string]worker{}
	stop := func(name string) { w := active[name]; w.cancel(); <-w.done; delete(active, name) }
	defer func() {
		for name := range active {
			stop(name)
		}
	}()
	syncWorkers := func() {
		probe, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		available := ipsec.Check(probe, m.config.NetworkSocket)
		cancel()
		m.ipsecAvailable.Store(available)
		desired := map[string]managedTUN{}
		code, body, err := network.Forward(ctx, m.config.NetworkSocket, "GET", "status", nil)
		if err == nil && code == 200 {
			var view struct {
				Transactions []network.Status `json:"transactions"`
			}
			if json.Unmarshal(body, &view) == nil {
				node := m.snapshot().NodeID
				m.bindings.mu.Lock()
				valid := m.bindings.view != nil && m.bindings.lease.Valid(time.Now())
				var allowed []model.AccessBinding
				if valid {
					for _, b := range m.bindings.disk.Bindings {
						if b.Consumer == node {
							if _, err := resourceRule(m.bindings.view, b); err == nil {
								allowed = append(allowed, b)
							}
						}
					}
				}
				m.bindings.mu.Unlock()
				guarded := make([]network.Status, 0, len(view.Transactions))
				for _, s := range view.Transactions {
					if strings.HasPrefix(s.Owner.Binding, "mesh-") {
						continue
					}
					if err := m.renewNetworkGuard(ctx, s); err != nil {
						continue
					}
					guarded = append(guarded, s)
				}
				desired = managedTUNs(guarded, allowed, node, valid)
			}
		}
		for name, w := range active {
			if next, ok := desired[name]; !ok || next != w.spec {
				stop(name)
				continue
			}
			select {
			case <-w.done:
				delete(active, name)
			default:
			}
		}
		for name, s := range desired {
			if _, ok := active[name]; ok {
				continue
			}
			child, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			active[name] = worker{spec: s, cancel: cancel, done: done}
			go func() { defer close(done); _ = tun.Run(child, s.Config) }()
		}
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	syncWorkers()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			syncWorkers()
		}
	}
}
