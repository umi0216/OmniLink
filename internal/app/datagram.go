package app

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"

	"stunturn/internal/access"
	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/transport/budget"
	"stunturn/internal/transport/datagram"
	"stunturn/internal/transport/stream"
)

func (g *Gateway) activateDatagrams(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	e := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 9)
		audit(d, "datagram.activate", d.Resources.Network)
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}
func (m *ClientManager) newDatagramPortAccess(rule PeerRule, tunnel *connectivity.WireGuard) *access.Session {
	pool := budget.New(model.ResourceLimits{Sessions: 32, ByPayload: map[model.Payload]int{model.Datagram: 32}})
	current := func() error { return m.checkConsumerGrant(rule) }
	return &access.Session{Spec: *rule.Access, DialDatagram: func(ctx context.Context) (net.Conn, error) {
		if e := current(); e != nil {
			return nil, e
		}
		release, e := pool.Acquire(model.Datagram)
		if e != nil {
			return nil, e
		}
		setup, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		c, e := tunnel.Net.DialContextTCPAddrPort(setup, netip.AddrPortFrom(connectivity.GatewayIP, connectivity.TunnelPort))
		if e != nil {
			release()
			return nil, e
		}
		if e = current(); e != nil {
			c.Close()
			release()
			return nil, e
		}
		return stream.Guard(ctx, datagram.OverStream(c), current, release), nil
	}}
}
func (m *ClientManager) serveDatagramPort(ctx context.Context, incoming net.Conn, rule PeerRule, target string) {
	current := func() error { return m.checkFixedService(rule, target) }
	if e := current(); e != nil {
		return
	}
	release, e := m.resourceBudget(rule).Acquire(model.Datagram)
	if e != nil {
		return
	}
	defer release()
	setup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, e := (&net.Dialer{}).DialContext(setup, "udp", target)
	if e != nil {
		return
	}
	defer out.Close()
	if e = current(); e != nil {
		return
	}
	guarded := stream.Guard(ctx, out, current, nil)
	defer guarded.Close()
	datagram.Bridge(ctx, datagram.OverStream(incoming), guarded)
}
