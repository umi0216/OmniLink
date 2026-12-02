package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"stunturn/internal/access"
	"stunturn/internal/connectivity"
	"stunturn/internal/egress"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/transport/budget"
	"stunturn/internal/transport/datagram"
	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/stream"
)

func (m *ClientManager) accessPolicy(rule PeerRule) *egress.Enforcer {
	return &egress.Enforcer{Scope: executionScope(rule), Current: func() ([]model.Service, error) {
		if m.checkConsumerGrant(rule) != nil || rule.ServicePolicy == nil {
			return nil, errors.New("missing consumer authorization")
		}
		p := m.peering
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := p.checkGrantLocked(rule); err != nil {
			return nil, err
		}
		return []model.Service{*rule.ServicePolicy}, nil
	}}
}

// Protocol adapters provide stream/target primitives; acquisition, budgets,
// source validation and current authorization remain in this shared factory.
type accessTransport struct {
	OpenStream func(context.Context) (net.Conn, error)
	DialTarget func(context.Context, string) (net.Conn, error)
}

func (m *ClientManager) newAccessSession(rule PeerRule, tunnel *connectivity.WireGuard) *access.Session {
	if rule.Protocol == "udp-fixed" {
		return m.newDatagramPortAccess(rule, tunnel)
	}
	return m.newAccessWithTransport(rule, accessTransport{OpenStream: func(ctx context.Context) (net.Conn, error) {
		return tunnel.Net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
	}})
}
func (m *ClientManager) newAccessWithTransport(rule PeerRule, transport accessTransport) *access.Session {
	policy := m.accessPolicy(rule)
	pool := budget.New(model.ResourceLimits{Sessions: 128, ByPayload: map[model.Payload]int{model.Stream: 128, model.Packet: 32, model.Datagram: 64}})
	check := func(network, address string) error { return policy.Check(network, address, netip.Addr{}) }
	open := transport.OpenStream
	dialTarget := transport.DialTarget
	if dialTarget == nil {
		dialTarget = func(ctx context.Context, address string) (net.Conn, error) {
			if open == nil {
				return nil, errors.New("target stream transport unavailable")
			}
			out, err := open(ctx)
			if err != nil {
				return nil, err
			}
			return egress.Request(ctx, out, address)
		}
	}
	session := &access.Session{Spec: *rule.Access, Check: check, CheckSource: m.sourceCheck(rule)}
	if rule.Access.DNS != nil && len(rule.Access.DNS.Routes) > 0 {
		session.ObserveDNS = m.domainObserver(rule)
	}
	session.DialFlow = func(ctx context.Context, network, address string) (net.Conn, error) {
		udp := network == "udp" && rule.Execution != nil && rule.Execution.Pipeline != nil && rule.Execution.Pipeline.Encoding == "target-datagram-v1"
		if network != "tcp" && !udp {
			return nil, errors.New("target stream supports TCP only")
		}
		if err := check(network, address); err != nil {
			return nil, err
		}
		payload := model.Stream
		if udp {
			payload = model.Datagram
		}
		release, err := pool.Acquire(payload)
		if err != nil {
			return nil, err
		}
		ok := false
		defer func() {
			if !ok {
				release()
			}
		}()
		setup, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		// Keep the original name: resolution and pinned policy belong to A.
		out, err := dialTarget(setup, address)
		if err != nil {
			return nil, err
		}
		if err = check(network, address); err != nil {
			out.Close()
			return nil, err
		}
		if udp {
			out = datagram.OverStream(out)
		}
		ok = true
		return stream.Guard(ctx, out, func() error { return check(network, address) }, release), nil
	}
	if open != nil && (rule.Execution.Pipeline.Encoding == "ipv4-packet-v2" || rule.Execution.Pipeline.Encoding == "ip-packet-v3") {
		session.DialPackets = func(ctx context.Context) (packet.Endpoint, error) {
			live := func() error { _, err := policy.Current(); return err }
			if err := live(); err != nil {
				return nil, err
			}
			release, err := pool.Acquire(model.Packet)
			if err != nil {
				return nil, err
			}
			setup, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			out, err := open(setup)
			if err != nil {
				release()
				return nil, err
			}
			if err = live(); err != nil {
				out.Close()
				release()
				return nil, err
			}
			return packet.NewStream(stream.Guard(ctx, out, live, release)), nil
		}
	}
	return session
}

// Planning is read-only. The save path re-reads the service and capabilities;
// neither this preview nor an online declaration grants data-plane access.
func (g *Gateway) planPeerAccess(w http.ResponseWriter, r *http.Request) {
	var p PeerRule
	if err := httpx.Decode(w, r, &p); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if p.Access == nil {
		httpx.Error(w, 400, errors.New("explicit access spec required"))
		return
	}
	if err := normalizePeerAccess(&p); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if err := validatePeerRule(p, g.store.snapshot().Nodes); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	p.ServicePolicy = nil
	p.Execution = nil
	if !g.exported(p) {
		httpx.Error(w, 409, errors.New("service or requested access unavailable"))
		return
	}
	if err := g.bindExecution(&p); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	if p.Mode != "auto" && p.Mode != "https" && !g.config.Connectivity.Enabled {
		httpx.Error(w, 409, errors.New("ICE/TURN disabled"))
		return
	}
	httpx.Reply(w, 200, map[string]any{"preview_only": true, "access": p.Access, "execution": p.Execution, "wire_protocol": p.Protocol, "service_revision": model.Digest(p.ServicePolicy), "listener_created": false, "network_applied": false})
}
