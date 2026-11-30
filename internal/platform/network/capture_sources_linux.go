//go:build linux

package network

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
)

// Source capture retains already-selected flows on their authorized interface
// when a temporary destination selector expires. It captures only newly owned
// virtual source addresses; physical/default host traffic is not selected.
func (l *Linux) validateSourceCapture(r Request) error {
	c := r.Capture
	if !r.KernelGuard || r.Mesh || l.nft == "" || c.UID != nil || len(c.Bypass) > 0 || len(c.Peers) > 0 || len(c.Sources) == 0 || len(c.Sources) > 16 {
		return errors.New("source capture requires an independent guarded interface")
	}
	var iface InterfaceSpec
	var guard GuardSpec
	var routes RouteSpec
	for _, res := range r.Resources {
		switch res.Kind {
		case TUN:
			if iface.Name != "" {
				return errors.New("source capture requires one interface")
			}
			var err error
			iface, err = spec[InterfaceSpec](res)
			if err != nil || iface.Forward {
				return errors.New("source capture requires a local interface")
			}
		case Firewall:
			if guard.Interface != "" {
				return errors.New("source capture requires one guard")
			}
			var err error
			guard, err = spec[GuardSpec](res)
			if err != nil {
				return err
			}
		case Route:
			if routes.Table != 0 {
				return errors.New("source capture requires one private table")
			}
			var err error
			routes, err = spec[RouteSpec](res)
			if err != nil {
				return err
			}
		case Rule:
		default:
			return errors.New("source capture cannot adopt forwarding or address translation")
		}
	}
	if iface.Name == "" || guard.Interface != iface.Name || !reflect.DeepEqual(guard.Capture, c) || routes.Table == 0 {
		return errors.New("source capture guard differs from interface intent")
	}
	owned := []string{}
	for _, text := range iface.Addresses {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return err
		}
		owned = append(owned, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String())
	}
	selected := slices.Clone(c.Sources)
	slices.Sort(owned)
	slices.Sort(selected)
	if !slices.Equal(owned, selected) {
		return errors.New("source capture must exactly cover its owned interface addresses")
	}
	defaults := map[string]bool{}
	for _, entry := range routes.Routes {
		p, err := prefix(entry.Destination)
		if err != nil {
			return err
		}
		if p.Bits() != 0 {
			return errors.New("source capture table must retain default flow routes")
		}
		if !entry.Blackhole {
			a, err := netip.ParseAddr(entry.Source)
			if err != nil || entry.Interface != iface.Name || a.Is6() != p.Addr().Is6() || !slices.Contains(selected, netip.PrefixFrom(a, a.BitLen()).String()) {
				return errors.New("source capture requires an owned preferred source")
			}
			defaults[entry.Destination] = true
		}
	}
	matched := map[string]int{}
	serviceBypass := map[string]int{}
	for _, res := range r.Resources {
		if res.Kind != Rule {
			continue
		}
		s, err := spec[RuleSpec](res)
		if err != nil {
			return err
		}
		family := ruleFamily(s)
		if s.BypassService {
			serviceBypass[family] = s.Priority
			continue
		}
		if !s.LocalOnly || s.BypassDestination || s.Table != routes.Table {
			return errors.New("source capture must use its own local table")
		}
		p, err := prefix(s.Destination)
		if err != nil {
			return err
		}
		if s.Source == "" {
			if p.Bits() == 0 {
				return errors.New("destination selection cannot become a default host capture")
			}
			continue // destination selector still requires the normal service bypass
		}
		if s.UID != nil || p.Bits() != 0 || !defaults[s.Destination] || !slices.Contains(selected, s.Source) || matched[s.Source] != 0 {
			return errors.New("source fallback must exactly cover an owned source")
		}
		matched[s.Source] = s.Priority
	}
	for _, source := range selected {
		priority := matched[source]
		if priority == 0 {
			return errors.New("missing source fallback")
		}
		if bypass := serviceBypass[familyOf(source)]; bypass > 0 && priority >= bypass {
			return errors.New("bound virtual sources must precede the service underlay bypass")
		}
	}
	return nil
}

func sourceCaptureObjects(s GuardSpec, table string) []nftObject {
	objects := []nftObject{
		{"chain": nftObject{"family": "inet", "table": table, "name": "capture", "type": "filter", "hook": "output", "prio": 300, "policy": "accept"}},
		{"chain": nftObject{"family": "inet", "table": table, "name": "source_gate"}},
	}
	rule := func(chain string, expr ...any) {
		objects = append(objects, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": chain, "expr": expr}})
	}
	for _, v6 := range []bool{false, true} {
		prefixes := nftPrefixes(s.Capture.Sources, v6)
		if len(prefixes) == 0 {
			continue
		}
		ip := "ip"
		if v6 {
			ip = "ip6"
		}
		rule("capture", nftMatch(nftPayload(ip, "saddr"), nftSet(prefixes), "=="), nftObject{"jump": nftObject{"target": "source_gate"}})
	}
	// No UID exception: even a service-owned socket explicitly bound to one of
	// these virtual sources must not fall back onto the physical network.
	rule("source_gate", nftMatch(nftMeta("oifname"), "lo", "=="), nftObject{"return": nil})
	rule("source_gate", nftMatch(nftMeta("oifname"), s.Interface, "=="), nftObject{"return": nil})
	rule("source_gate", nftObject{"drop": nil})
	return objects
}
