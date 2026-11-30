//go:build linux

package network

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
)

// Mesh tables intentionally include service-account traffic too. Therefore the
// virtual scope must be disjoint from all physical connected/static routes and
// host addresses. Existing OS network configuration is never replaced.
func (l *Linux) checkMeshPhysical(ctx context.Context, r Request) error {
	owned := map[string]bool{}
	var scope []netip.Prefix
	for _, v := range r.Resources {
		if v.Kind == TUN || v.Kind == TAP {
			s, _ := spec[InterfaceSpec](v)
			owned[s.Name] = true
			for _, a := range s.Addresses {
				p, e := netip.ParsePrefix(a)
				if e == nil {
					scope = append(scope, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
				}
			}
		}
		if v.Kind == Route {
			s, _ := spec[RouteSpec](v)
			for _, route := range s.Routes {
				if !route.Blackhole {
					p, e := netip.ParsePrefix(route.Destination)
					if e == nil {
						scope = append(scope, p)
					}
				}
			}
		}
	}
	routes, e := l.routes(ctx)
	if e != nil {
		return e
	}
	for _, x := range routes {
		if owned[x.Dev] || x.Table != nil && !number(x.Table, 254) && !number(x.Table, 255) && x.Table != "main" && x.Table != "local" {
			continue
		}
		if x.Dst == "default" || x.Dst == "" {
			continue
		}
		text := x.Dst
		if !strings.Contains(text, "/") {
			if a, e := netip.ParseAddr(text); e == nil {
				text = netip.PrefixFrom(a, a.BitLen()).String()
			}
		}
		p, e := netip.ParsePrefix(text)
		if e != nil || p.Bits() == 0 {
			continue
		}
		for _, candidate := range scope {
			if candidate.Overlaps(p) {
				return errors.New("Mesh address scope overlaps an existing physical/local route")
			}
		}
	}
	return nil
}
func (l *Linux) CheckRenewal(ctx context.Context, r Request) error {
	if res, ok := DNSResource(r.Resources); ok {
		s, err := spec[DNSSpec](res)
		if err != nil {
			return err
		}
		return l.checkDNSListeners(ctx, s)
	}
	for _, res := range r.Resources {
		if res.Kind == Forwarding {
			s, err := spec[ForwardingSpec](res)
			if err != nil {
				return err
			}
			if err = l.checkAttachmentRoutes(ctx, s); err != nil {
				return err
			}
		}
	}
	if r.Mesh {
		return l.checkMeshPhysical(ctx, r)
	}
	return nil
}
func (l *Linux) setForward(s InterfaceSpec) error {
	value := "0"
	if s.Forward {
		value = "1"
	}
	for _, family := range forwardingFamilies(s) {
		path := "/proc/sys/net/" + family + "/conf/" + s.Name + "/forwarding"
		current, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(current)) != value {
			if err := os.WriteFile(path, []byte(value), 0600); err != nil {
				return err
			}
		}
		if family == "ipv6" {
			force := ForwardingSpec{Interface: s.Name, Family: family}
			_, err := forwardingRead(force, "force_forwarding")
			if err == nil {
				if err = forwardingWrite(force, "force_forwarding", map[bool]int{false: 0, true: 1}[s.Forward]); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			} else if s.Forward {
				global, err := forwardingRead(ForwardingSpec{Interface: "all", Family: family}, "forwarding")
				if err != nil {
					return err
				}
				if global != 1 {
					return errors.New("IPv6 forwarding requires force_forwarding or operator-enabled global forwarding")
				}
			}
		}
	}
	return nil
}
func (l *Linux) checkForward(s InterfaceSpec) error {
	value := "0"
	if s.Forward {
		value = "1"
	}
	for _, family := range forwardingFamilies(s) {
		b, err := os.ReadFile("/proc/sys/net/" + family + "/conf/" + s.Name + "/forwarding")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(b)) != value {
			return errors.New("owned interface forwarding changed")
		}
		if family == "ipv6" {
			force, err := forwardingRead(ForwardingSpec{Interface: s.Name, Family: family}, "force_forwarding")
			if err == nil {
				if force != map[bool]int{false: 0, true: 1}[s.Forward] {
					return errors.New("owned IPv6 force_forwarding changed")
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			} else if s.Forward {
				global, err := forwardingRead(ForwardingSpec{Interface: "all", Family: family}, "forwarding")
				if err != nil {
					return err
				}
				if global != 1 {
					return errors.New("IPv6 global forwarding no longer available")
				}
			}
		}
	}
	return nil
}

func forwardingFamilies(s InterfaceSpec) []string {
	families := []string{"ipv4"}
	for _, a := range s.Addresses {
		if strings.Contains(a, ":") {
			families = append(families, "ipv6")
			break
		}
	}
	return families
}
