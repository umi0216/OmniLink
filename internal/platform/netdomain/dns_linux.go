//go:build linux

package netdomain

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"stunturn/internal/platform/network"
	"stunturn/internal/transport/meshdns"
	"sync"
	"time"
)

type dnsInstance struct {
	mu      sync.RWMutex
	request DNSUpdate
	cancel  context.CancelFunc
	done    chan struct{}
	err     error
}

func (d *dnsInstance) lookup(name string) []netip.Addr {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !time.Now().Before(d.request.Until) {
		return nil
	}
	return append([]netip.Addr(nil), d.request.Names[name]...)
}
func (w *worker) stopDNS() {
	if w.dns != nil {
		w.dns.cancel()
		<-w.dns.done
		w.dns = nil
	}
}
func validateDNS(req DNSUpdate, s network.Status, lease network.GuardLease) error {
	if req.TransactionRef != lease.TransactionRef || !req.Until.After(time.Now()) || req.Until.After(lease.Until) || len(req.Names) > 256 {
		return errors.New("DNS requires a current bounded network lease")
	}
	host, port, err := net.SplitHostPort(req.Address)
	n, perr := strconv.Atoi(port)
	if err != nil || perr != nil || n < 1024 || n > 65535 || host != "127.0.0.1" && host != "::1" {
		return errors.New("namespace DNS requires loopback and an unprivileged port")
	}
	var allowed []netip.Prefix
	for _, res := range s.Owned {
		if res.Kind != network.Firewall {
			continue
		}
		guard, err := network.DecodeGuard(res)
		if err != nil {
			return err
		}
		for _, p := range network.GuardPolicies(guard) {
			if p.Direction == "provider" {
				continue
			}
			for _, text := range p.Destinations {
				prefix, err := netip.ParsePrefix(text)
				if err != nil {
					return err
				}
				allowed = append(allowed, prefix)
			}
		}
	}
	for name, addresses := range req.Names {
		if len(name) > 253 || !strings.HasSuffix(name, ".mesh.") || len(addresses) == 0 || len(addresses) > 16 {
			return errors.New("invalid bounded Mesh DNS record")
		}
		for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("invalid Mesh DNS label")
			}
			for _, c := range label {
				if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
					return errors.New("invalid Mesh DNS name")
				}
			}
		}
		for _, addr := range addresses {
			found := false
			if addr.IsValid() && !addr.Is4In6() && addr.Zone() == "" {
				for _, p := range allowed {
					if p.Contains(addr) {
						found = true
						break
					}
				}
			}
			if !found {
				return errors.New("DNS target lies outside the current consumer authorization")
			}
		}
	}
	return nil
}
func (w *worker) updateDNS(req DNSUpdate) error {
	s, err := w.current(req.TransactionRef)
	if err != nil {
		return err
	}
	if req.Address == "" && len(req.Names) == 0 {
		w.stopDNS()
		return nil
	}
	if err = validateDNS(req, s, w.lease); err != nil {
		return err
	}
	now := time.Now()
	req.Until = now.Add(req.Until.Sub(now))
	if w.dns != nil {
		select {
		case <-w.dns.done:
			w.dns = nil
		default:
		}
	}
	if w.dns != nil && w.dns.request.Address == req.Address && w.dns.request.TransactionRef == req.TransactionRef {
		w.dns.mu.Lock()
		w.dns.request = req
		w.dns.mu.Unlock()
		return nil
	}
	w.stopDNS()
	ctx, cancel := context.WithCancel(w.ctx)
	d := &dnsInstance{request: req, cancel: cancel, done: make(chan struct{})}
	ready := make(chan struct{})
	go func() {
		defer close(d.done)
		d.err = meshdns.ServeDNSReady(ctx, req.Address, d.lookup, func() { close(ready) })
	}()
	select {
	case <-d.done:
		cancel()
		return d.err
	case <-ready:
		w.dns = d
		return nil
	case <-ctx.Done():
		cancel()
		<-d.done
		return ctx.Err()
	}
}
