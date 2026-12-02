package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"stunturn/internal/model"
	"stunturn/internal/transport/meshdns"
	"time"
)

func validateMeshDNS(value string) error {
	if value == "" {
		return nil
	}
	h, p, e := net.SplitHostPort(value)
	n, err := strconv.Atoi(p)
	if e != nil || err != nil || (h != "127.0.0.1" && h != "::1") || n < 1024 || n > 65535 {
		return errors.New("Mesh DNS 需要回环地址和 1024–65535 端口")
	}
	return nil
}

// Names are derived from immutable node identities, not untrusted display names.
// Only live, executable consumer grants appear. Every lookup rechecks authority.
func (m *ClientManager) meshNames() map[string][]string { return m.meshNamesFor(m.native.config()) }
func (m *ClientManager) meshNamesFor(c meshConfig) map[string][]string {
	out := map[string][]string{}
	if !c.Enabled {
		return out
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	s := m.bindings
	if s.view == nil || !s.lease.Valid(time.Now()) {
		return out
	}
	for _, b := range s.disk.Bindings {
		if b.Access.Mode != "mesh" {
			continue
		}
		p, err := s.plan(b)
		if err != nil || p.Targets == nil || p.Targets.RoutingDomain != c.Ownership.RoutingDomain || nativeLocalScope(c, p, m.snapshot().NodeID) != nil {
			continue
		}
		name := "n-" + model.Digest([]string{c.Network, p.Provider})[:20] + ".mesh."
		for _, v := range p.Targets.Prefixes {
			prefix, e := netip.ParsePrefix(v)
			if e == nil && prefix.Bits() == prefix.Addr().BitLen() && !slices.Contains(out[name], prefix.Addr().String()) {
				out[name] = append(out[name], prefix.Addr().String())
			}
		}
	}
	return out
}
func (m *ClientManager) maintainMeshDNS(ctx context.Context) { m.maintainMeshDNSRuntime(ctx, m.native) }
func (m *ClientManager) maintainMeshDNSRuntime(ctx context.Context, n *nativeMesh) {
	if n.config().Isolated {
		return
	}
	var address string
	var cancel context.CancelFunc
	var done chan error
	stop := func() {
		if cancel != nil {
			cancel()
			<-done
			cancel = nil
		}
		address = ""
	}
	defer stop()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		c := n.config()
		wanted := c.DNS
		if !c.Enabled {
			wanted = ""
		}
		if cancel != nil {
			select {
			case e := <-done:
				n.mu.Lock()
				n.dnsError = fmt.Sprint(e)
				n.mu.Unlock()
				stop()
			default:
				n.mu.Lock()
				n.dnsError = ""
				n.mu.Unlock()
			}
		}
		if wanted != address {
			stop()
			if wanted != "" {
				dnsCtx, cancelDNS := context.WithCancel(ctx)
				cancel = cancelDNS
				address = wanted
				done = make(chan error, 1)
				go func(addr string, ch chan error) {
					ch <- meshdns.ServeDNS(dnsCtx, addr, func(name string) []netip.Addr {
						var out []netip.Addr
						for _, v := range m.meshNamesFor(n.config())[name] {
							if a, e := netip.ParseAddr(v); e == nil {
								out = append(out, a)
							}
						}
						return out
					})
					close(ch)
				}(address, done)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
