package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/transport/budget"
	"stunturn/internal/transport/stream"
)

// PolicySource returns the intersection of the current local declaration and
// authority-bound ceilings. It must also check the current grant/lease locally.
type PolicySource func() ([]model.Service, error)
type Enforcer struct {
	Current PolicySource
	Budget  budget.Acquirer
	Scope   *FlowScope
}

// FlowScope is the negotiated traffic ceiling, separate from service policy.
type FlowScope struct {
	Networks, Families []string
	DomainTarget       bool
}

func NewBudget() *budget.Pool {
	return budget.New(model.ResourceLimits{Sessions: 128, ByPayload: map[model.Payload]int{model.Stream: 128, model.Datagram: 64}})
}
func StaticPolicy(s model.Service) *Enforcer {
	return &Enforcer{Current: func() ([]model.Service, error) { return []model.Service{s}, nil }, Budget: NewBudget()}
}
func (e *Enforcer) Check(network, address string, pinned netip.Addr) error {
	if e == nil || e.Current == nil {
		return errors.New("missing policy source")
	}
	policies, err := e.Current()
	if err != nil {
		return err
	}
	if len(policies) == 0 {
		return errors.New("missing authorization ceiling")
	}
	host, portRaw, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	host, err = normalizeExitHost(host)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("invalid target port")
	}
	if !pinned.IsValid() {
		pinned, _ = netip.ParseAddr(host)
	}
	if e.Scope != nil {
		if !slices.Contains(e.Scope.Networks, network) {
			return errors.New("protocol outside negotiated scope")
		}
		if _, err := netip.ParseAddr(host); err != nil && !e.Scope.DomainTarget {
			return errors.New("domain target outside negotiated scope")
		}
		if pinned.IsValid() {
			family := "ipv4"
			if pinned.Unmap().Is6() {
				family = "ipv6"
			}
			if !slices.Contains(e.Scope.Families, family) {
				return errors.New("address family outside negotiated scope")
			}
		}
	}
	if pinned.IsValid() {
		pinned = pinned.Unmap()
		if !publicExitIP(pinned) {
			return errors.New("exit target is not public")
		}
	}
	for _, s := range policies {
		if !s.Enabled {
			return errors.New("service disabled")
		}
		d, err := model.NormalizeLegacyService("", "", s)
		if err != nil || d.Exit == nil {
			return errors.New("invalid exit policy")
		}
		p := d.Exit
		if !p.PublicOnly || !slices.Contains(p.Networks, network) || !p.Ports.Allows(uint16(port)) {
			return errors.New("target protocol or port denied")
		}
		if pinned.IsValid() {
			family := "ipv4"
			if pinned.Is6() {
				family = "ipv6"
			}
			if !slices.Contains(p.Families, family) {
				return errors.New("target address family denied")
			}
		}
		allowed := false
		for _, pattern := range p.Hosts {
			if pattern == "*" {
				allowed = true
				break
			}
			wildcard := strings.HasPrefix(pattern, "*.")
			base, err := normalizeExitHost(strings.TrimPrefix(pattern, "*."))
			if err != nil {
				return err
			}
			if !wildcard && host == base || wildcard && strings.HasSuffix(host, "."+base) {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New("target host denied")
		}
	}
	return nil
}

// Dial is used by independent stream and packet executors. Policy is checked
// before DNS/dial, after resolution, after dial, and on subsequent socket I/O.
func (e *Enforcer) Dial(ctx context.Context, network, address string, resolver exitResolver, dial exitDialer) (net.Conn, error) {
	if err := e.Check(network, address, netip.Addr{}); err != nil {
		return nil, err
	}
	host, port, _ := net.SplitHostPort(address)
	host, _ = normalizeExitHost(host)
	setup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		var err error
		query := "ip"
		if e.Scope != nil && len(e.Scope.Families) == 1 {
			if e.Scope.Families[0] == "ipv4" {
				query = "ip4"
			} else if e.Scope.Families[0] == "ipv6" {
				query = "ip6"
			}
		}
		ips, err = resolver.LookupNetIP(setup, query, host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("target has no addresses")
	}
	for _, ip := range ips {
		if err := e.Check(network, address, ip); err != nil {
			return nil, err
		}
	}
	if e.Budget == nil {
		return nil, errors.New("missing resource budget")
	}
	kind := model.Stream
	if network == "udp" {
		kind = model.Datagram
	}
	release, err := e.Budget.Acquire(kind)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			release()
		}
	}()
	for _, ip := range ips {
		if err = e.Check(network, address, ip); err != nil {
			return nil, err
		}
		var c net.Conn
		c, err = dial(setup, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err != nil {
			continue
		}
		if err = e.Check(network, address, ip); err != nil {
			c.Close()
			return nil, err
		}
		success = true
		return stream.Guard(ctx, c, func() error { return e.Check(network, address, ip) }, release), nil
	}
	return nil, err
}
