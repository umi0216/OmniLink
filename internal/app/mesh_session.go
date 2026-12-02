package app

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/mesh"
	"stunturn/internal/model"
	"stunturn/internal/transport/budget"
	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/stream"
	"stunturn/internal/transport/transit"
)

func (m *ClientManager) nativeGuard(p PeerRule) *packet.NativeGuard {
	sources, _ := model.ParseSourceSet(p.Sources.Prefixes)
	targets, _ := model.ParseSourceSet(p.Targets.Prefixes)
	return packet.NewNativeGuardOptions(func(f packet.NativeFlow) error {
		if err := m.nativeCurrent(p); err != nil {
			return err
		}
		family := "ipv4"
		if f.Source.Is6() {
			family = "ipv6"
		}
		if !sources.Allows(f.Source) || !targets.Allows(f.Destination) || !slices.Contains(p.Execution.Pipeline.Families, family) || !slices.Contains(p.Execution.Pipeline.Networks, f.Network) {
			return errors.New("packet exceeds native scope")
		}
		if f.Network != "icmp" && !p.ServicePolicy.Network.Ports.Allows(f.DestinationPort) {
			return errors.New("native target port denied")
		}
		return nil
	}, slices.Contains(p.Execution.Pipeline.Features, connectivity.EndpointICMPFeedback), slices.Contains(p.Execution.Pipeline.Features, connectivity.IPv6BoundedOptions))
}
func (m *ClientManager) nativeBudget(p PeerRule) (func(), error) {
	return m.payloadBudget(p, model.Packet)
}
func (m *ClientManager) payloadBudget(p PeerRule, payload model.Payload) (func(), error) {
	pc := m.peering
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.budgets == nil {
		pc.budgets = map[string]*budget.Pool{}
	}
	service := string(payload) + ":" + p.Provider + ":" + p.Service
	grant := string(payload) + "-grant:" + model.Digest(p.ResourceGrant.Ref)
	if pc.budgets[service] == nil {
		pc.budgets[service] = budget.New(model.ResourceLimits{Sessions: 128, ByPayload: map[model.Payload]int{payload: 128}})
	}
	if pc.budgets[grant] == nil {
		pc.budgets[grant] = budget.New(p.ResourceGrant.Limits)
	}
	return budget.Group{pc.budgets[service], pc.budgets[grant]}.Acquire(payload)
}
func (m *ClientManager) serveNative(ctx context.Context, c net.Conn, p PeerRule, provider bool) error {
	return m.serveNativeEndpoint(ctx, packet.NewStream(stream.Guard(ctx, c, func() error { return m.nativeCurrent(p) }, nil)), p, provider)
}
func (m *ClientManager) serveNativeEndpoint(ctx context.Context, endpoint packet.Endpoint, p PeerRule, provider bool) error {
	defer endpoint.Close()
	if err := m.nativeCurrent(p); err != nil {
		return err
	}
	release, err := m.nativeBudget(p)
	if err != nil {
		return err
	}
	defer release()
	if packetIntermediate(p, m.snapshot().NodeID) {
		n, err := m.meshRuntimeFor(p)
		if err != nil {
			return err
		}
		side := 1
		if provider {
			side = 0
		}
		return n.transitHub().Join(ctx, packetRouteKey(p), side, transit.Leg{Endpoint: endpoint, Guard: m.nativeGuard(p)}, n.config().QoS)
	}
	// Both ends may negotiate before the local helper has completed its plan.
	deadline := time.NewTimer(45 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := m.nativeCurrent(p); err != nil {
			return err
		}
		n, err := m.meshRuntimeFor(p)
		if err != nil {
			return err
		}
		n.mu.Lock()
		router := n.router
		n.mu.Unlock()
		if router != nil {
			peer, prefixes := p.Provider, p.Targets.Prefixes
			if provider {
				peer, prefixes = p.Consumer, p.Sources.Prefixes
			}
			metric := 100
			if p.Binding != nil && p.ResourceGrant != nil && p.Execution != nil && p.Execution.Pipeline != nil {
				b := model.AccessBinding{Ref: *p.Binding, Grant: p.ResourceGrant.Ref, Profile: p.Execution.Pipeline.Profile, PathPolicy: p.Mode, Access: model.AccessSpec{Mode: "mesh"}}
				if isMeshStandbyBinding(b, p.Consumer) {
					metric = 200
				}
			}
			var hops []string
			if p.Transit != nil {
				_, hops, _ = packetRouteRoot(p)
				if provider {
					slices.Reverse(hops)
				}
			}
			return router.Attach(ctx, mesh.Link{Hops: hops, ID: p.ID, BaseMetric: metric, Health: routeHealth(ctx), Peer: peer, Profile: p.Execution.Pipeline.Profile, Prefixes: prefixes, Provider: provider, Endpoint: endpoint, Guard: m.nativeGuard(p)})
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("native network helper not ready")
		case <-tick.C:
		}
	}
}

// The consumer initiates one packet stream inside the authenticated transport.
// There is no public/local TCP proxy listener for a native Mesh binding.
type nativeListener struct {
	ctx   context.Context
	dial  func(context.Context) (net.Conn, error)
	once  bool
	stop  chan struct{}
	close sync.Once
}

func (n *nativeListener) Accept() (net.Conn, error) {
	if !n.once {
		n.once = true
		ctx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
		defer cancel()
		return n.dial(ctx)
	}
	select {
	case <-n.ctx.Done():
		return nil, n.ctx.Err()
	case <-n.stop:
		return nil, net.ErrClosed
	}
}
func (n *nativeListener) Close() error   { n.close.Do(func() { close(n.stop) }); return nil }
func (n *nativeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
