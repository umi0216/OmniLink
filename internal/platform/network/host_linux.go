//go:build linux

package network

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ti-mo/conntrack"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
)

func hostTable(s HostSpec) string {
	h := sha256.Sum256([]byte(s.Name))
	return "omnilink_h_" + hex.EncodeToString(h[:10])
}
func hostFilterPrefix(text string) bool {
	p, e := netip.ParsePrefix(text)
	return e == nil && p.Bits() > 0
}
func hostNFT(s HostSpec, token string) []nftObject {
	table := hostTable(s)
	out := []nftObject{{"table": nftObject{"family": "inet", "name": table, "comment": tag(token)}}}
	chain := func(name, kind, hook string, prio int) {
		out = append(out, nftObject{"chain": nftObject{"family": "inet", "table": table, "name": name, "type": kind, "hook": hook, "prio": prio, "policy": "accept"}})
	}
	rule := func(name string, expr ...any) {
		out = append(out, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": name, "expr": expr}})
	}
	for _, direction := range []string{"input", "output", "forward"} {
		chain(direction, "filter", direction, -5)
		scopes := []string{"iifname"}
		if direction == "output" {
			scopes = []string{"oifname"}
		}
		if direction == "forward" {
			scopes = append(scopes, "oifname")
		}
		for _, scope := range scopes {
			base := func() []any { return []any{nftMatch(nftMeta(scope), s.Name, "==")} }
			// Return flows are restricted to this zone; no global connection exemption.
			rule(direction, append(base(), nftMatch(nftObject{"ct": nftObject{"key": "state"}}, nftSet([]any{"established", "related"}), "=="), nftObject{"accept": nil})...)
			if s.DHCP != nil && direction == "input" {
				rule(direction, append(base(), nftMatch(nftMeta("nfproto"), "ipv4", "=="), nftMatch(nftPayload("udp", "sport"), 68, "=="), nftMatch(nftPayload("udp", "dport"), 67, "=="), nftObject{"accept": nil})...)
			}
			// IPv6 neighbor discovery is required for the configured LAN addresses.
			if direction != "forward" {
				rule(direction, append(base(), nftMatch(nftPayload("ip6", "hoplimit"), 255, "=="), nftMatch(nftPayload("icmpv6", "type"), nftSet([]any{"nd-neighbor-solicit", "nd-neighbor-advert"}), "=="), nftObject{"accept": nil})...)
			}
			for _, r := range s.Zone.Rules {
				if r.Direction != direction || r.Scope == "ingress" && scope != "iifname" || r.Scope == "egress" && scope != "oifname" {
					continue
				}
				expr := base()
				if !hostFilterPrefix(r.Source) && !hostFilterPrefix(r.Destination) && r.Protocol != "icmp" {
					expr = append(expr, nftMatch(nftMeta("nfproto"), r.Family, "=="))
				}
				family := "ip"
				if r.Family == "ipv6" {
					family = "ip6"
				}
				for _, v := range []struct{ field, text string }{{"saddr", r.Source}, {"daddr", r.Destination}} {
					if hostFilterPrefix(v.text) {
						expr = append(expr, nftMatch(nftPayload(family, v.field), nftPrefixes([]string{v.text}, r.Family == "ipv6")[0], "=="))
					}
				}
				if r.Protocol != "any" && len(r.Ports) == 0 {
					proto := r.Protocol
					if proto == "icmp" && r.Family == "ipv6" {
						proto = "ipv6-icmp"
					}
					expr = append(expr, nftMatch(nftMeta("l4proto"), proto, "=="))
				}
				if len(r.Ports) > 0 {
					ports := []any{}
					for _, p := range r.Ports {
						ports = append(ports, p)
					}
					expr = append(expr, nftMatch(nftPayload(r.Protocol, "dport"), nftSet(ports), "=="))
				}
				if r.Action == "reject" {
					expr = append(expr, nftObject{"reject": nftObject{"type": "icmpx", "expr": "admin-prohibited"}})
				} else {
					expr = append(expr, nftObject{r.Action: nil})
				}
				rule(direction, expr...)
			}
			policy := s.Zone.Input
			if direction == "output" {
				policy = s.Zone.Output
			}
			if direction == "forward" {
				policy = s.Zone.Forward
			}
			rule(direction, append(base(), nftObject{policy: nil})...)
		}
	}
	if len(s.NAT) > 0 {
		chain("prerouting", "nat", "prerouting", -101)
		chain("postrouting", "nat", "postrouting", 99)
	}
	for _, n := range s.NAT {
		expr := []any{}
		if n.Kind == "dnat" {
			expr = append(expr, nftMatch(nftMeta("iifname"), s.Name, "=="), nftMatch(nftPayload("ip", "daddr"), n.Destination, "=="), nftMatch(nftPayload(n.Protocol, "dport"), n.Port, "=="), hostLabelWrite(s, token), nftObject{"dnat": nftObject{"family": "ip", "addr": n.ToAddress, "port": n.ToPort}})
			rule("prerouting", expr...)
		} else {
			expr = append(expr, nftMatch(nftMeta("iifname"), s.Name, "=="), nftMatch(nftMeta("oifname"), n.Egress, "=="), nftMatch(nftPayload("ip", "saddr"), nftPrefixes([]string{n.Source}, false)[0], "=="))
			expr = append(expr, hostLabelWrite(s, token))
			if n.Kind == "snat" {
				expr = append(expr, nftObject{"snat": nftObject{"family": "ip", "addr": n.ToAddress}})
			} else {
				expr = append(expr, nftObject{"masquerade": nil})
			}
			rule("postrouting", expr...)
		}
	}
	return out
}
func (l *Linux) validateHost(r Request) error {
	if !l.hostNetworks || l.nft == "" {
		return errors.New("host network management requires helper allow_host_networks and kernel guard")
	}
	if err := ValidateHostRequest(r); err != nil {
		return err
	}
	s, e := spec[HostSpec](r.Resources[0])
	if e != nil {
		return e
	}
	if s.DHCP != nil && l.dnsmasq == "" {
		return errors.New("DHCP requires dnsmasq and systemd-run")
	}
	return nil
}
func hostParentIdentity(name string) (*HostParent, error) {
	image, e := forwardingIdentity(ForwardingSpec{Interface: name})
	if e != nil {
		return nil, e
	}
	return &HostParent{Index: image.Index, MAC: image.MAC, BootID: image.BootID}, nil
}
func (l *Linux) prepareHost(r Request) (Request, error) {
	s, e := spec[HostSpec](r.Resources[0])
	if e != nil {
		return r, e
	}
	if s.Kind == "vlan" {
		s.ParentIdentity, e = hostParentIdentity(s.Parent)
		if e != nil {
			return r, e
		}
	}
	r.Resources[0].Spec, e = json.Marshal(s)
	return r, e
}
func checkHostParent(s HostSpec) error {
	if s.Kind != "vlan" {
		return nil
	}
	current, e := hostParentIdentity(s.Parent)
	if e != nil {
		return e
	}
	if s.ParentIdentity == nil || *current != *s.ParentIdentity {
		return errors.New("VLAN parent changed since preview; preview again")
	}
	return nil
}
func hostForward(s HostSpec, family string) bool {
	return s.Zone.Forward == "accept" || family == "ipv4" && len(s.NAT) > 0 || slices.ContainsFunc(s.Zone.Rules, func(r HostRule) bool { return r.Direction == "forward" && r.Family == family && r.Action == "accept" })
}
func checkHostIPv6Forward(s HostSpec) error {
	if !hostForward(s, "ipv6") {
		return nil
	}
	if _, e := os.Stat("/proc/sys/net/ipv6/conf/default/force_forwarding"); e == nil {
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	v, e := forwardingRead(ForwardingSpec{Interface: "all", Family: "ipv6"}, "forwarding")
	if e != nil {
		return e
	}
	if v != 1 {
		return errors.New("IPv6 zone forwarding requires interface-level kernel support or operator-enabled IPv6 forwarding")
	}
	return nil
}
func (l *Linux) checkHost(ctx context.Context, r Request) error {
	if e := l.validateHost(r); e != nil {
		return e
	}
	s, _ := spec[HostSpec](r.Resources[0])
	if s.DHCP != nil {
		if _, e := l.hostDHCPNamespace(ctx); e != nil {
			return e
		}
	}
	if e := checkHostParent(s); e != nil {
		return e
	}
	if e := checkHostIPv6Forward(s); e != nil {
		return e
	}
	links, e := l.links(ctx)
	if e != nil {
		return e
	}
	parent := s.Kind != "vlan"
	egress := map[string]bool{}
	for _, link := range links {
		if link.Name == s.Name {
			return errors.New("interface already exists; refusing takeover")
		}
		if link.Name == s.Parent {
			if !slices.Contains(link.Flags, "UP") {
				return errors.New("VLAN parent interface is down")
			}
			parent = true
		}
		egress[link.Name] = true
	}
	if !parent {
		return errors.New("VLAN parent interface does not exist")
	}
	for _, n := range s.NAT {
		if n.Egress != "" && !egress[n.Egress] {
			return errors.New("NAT egress interface does not exist")
		}
	}
	type address struct {
		Local string `json:"local"`
		Bits  int    `json:"prefixlen"`
	}
	rows, e := queryRows[struct {
		Info []address `json:"addr_info"`
	}](ctx, l, "-j", "address", "show")
	if e != nil {
		return e
	}
	for _, a := range s.Addresses {
		p, _ := netip.ParsePrefix(a)
		for _, row := range rows {
			for _, old := range row.Info {
				v, e := netip.ParseAddr(old.Local)
				if e == nil && p.Overlaps(netip.PrefixFrom(v, old.Bits)) {
					return errors.New("LAN subnet overlaps an existing interface")
				}
			}
		}
	}
	exists, e := l.nftTableExists(ctx, hostTable(s))
	if e != nil {
		return e
	}
	if exists {
		return errors.New("zone table already exists; refusing takeover")
	}
	var commands []nftObject
	for _, obj := range hostNFT(s, "preview") {
		commands = append(commands, nftObject{"add": obj})
	}
	data, _ := json.Marshal(nftObject{"nftables": commands})
	_, e = l.nftRun(ctx, data, "-c", "-j", "-f", "-")
	return e
}
func (l *Linux) createHost(ctx context.Context, token string, r Resource) error {
	s, e := spec[HostSpec](r)
	if e != nil {
		return e
	}
	if e = checkHostParent(s); e != nil {
		return e
	}
	// Install restrictive policy before the interface becomes reachable.
	if e = l.createNFTObjects(ctx, hostNFT(s, token)); e != nil {
		return e
	}
	if e = createHostLink(ctx, s, token); e != nil {
		return e
	}
	if _, e = l.run(ctx, "link", "set", "dev", s.Name, "alias", tag(token)); e != nil {
		return e
	}
	if _, e = l.run(ctx, "link", "set", "dev", s.Name, "addrgenmode", "none"); e != nil {
		return e
	}
	for _, a := range s.Addresses {
		if _, e = l.run(ctx, "address", "add", a, "dev", s.Name); e != nil {
			return e
		}
	}
	if _, e = l.run(ctx, "link", "set", "dev", s.Name, "up"); e != nil {
		return e
	}
	if hostForward(s, "ipv4") {
		if e = forwardingWrite(ForwardingSpec{Interface: s.Name, Family: "ipv4"}, "forwarding", 1); e != nil {
			return e
		}
	}
	if hostForward(s, "ipv6") {
		if _, e = os.Stat(forwardingPath(ForwardingSpec{Interface: s.Name, Family: "ipv6"}, "force_forwarding")); e == nil {
			if e = forwardingWrite(ForwardingSpec{Interface: s.Name, Family: "ipv6"}, "force_forwarding", 1); e != nil {
				return e
			}
		} else if e = checkHostIPv6Forward(s); e != nil {
			return e
		}
	}
	if s.DHCP != nil {
		return l.startHostDHCP(ctx, s, token)
	}
	return nil
}
func (l *Linux) inspectHost(ctx context.Context, token string, r Resource, complete bool) error {
	s, e := spec[HostSpec](r)
	if e != nil {
		return e
	}
	if e = l.inspectNFTObjects(ctx, hostTable(s), "", hostNFT(s, token), complete); e != nil {
		return e
	}
	rows, e := queryRows[struct {
		Name    string   `json:"ifname"`
		Alias   string   `json:"ifalias"`
		Address string   `json:"address"`
		Group   string   `json:"group"`
		Parent  string   `json:"link"`
		MTU     int      `json:"mtu"`
		Master  string   `json:"master"`
		Flags   []string `json:"flags"`
		Info    struct {
			Kind string `json:"info_kind"`
			Data struct {
				ID int `json:"id"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}](ctx, l, "-d", "-j", "link", "show")
	if e != nil {
		return e
	}
	found := false
	for _, x := range rows {
		if x.Master == s.Name {
			return errors.New("LAN has externally attached ports; detach them before recovery")
		}
		if x.Name != s.Name {
			continue
		}
		found = true
		mac, group := hostLinkIdentity(token)
		if x.Address != mac.String() || x.Group != strconv.FormatUint(uint64(group), 10) || (x.Alias != tag(token) && (complete || x.Alias != "")) || x.Info.Kind != s.Kind || x.Master != "" || s.Kind == "vlan" && (x.Info.Data.ID != s.VLAN || x.Parent != s.Parent) {
			return errors.New("LAN interface ownership changed")
		}
		if complete && (x.MTU != s.MTU || !slices.Contains(x.Flags, "UP")) {
			return errors.New("LAN interface configuration changed")
		}
		if e = l.checkAddresses(ctx, InterfaceSpec{Name: s.Name, Addresses: s.Addresses}, complete); e != nil {
			return e
		}
	}
	if !found && complete {
		return errors.New("owned LAN interface missing")
	}
	if s.DHCP != nil {
		return l.inspectHostDHCP(ctx, s, token, complete)
	}
	return nil
}
func (l *Linux) removeHost(ctx context.Context, token string, r Resource) error {
	s, e := spec[HostSpec](r)
	if e != nil {
		return e
	}
	if e = l.inspectHost(ctx, token, r, false); e != nil {
		return e
	}
	if s.DHCP != nil {
		if e = l.stopHostDHCP(ctx, s, token); e != nil {
			return e
		}
	}
	links, e := l.links(ctx)
	if e != nil {
		return e
	}
	for _, x := range links {
		if x.Name == s.Name {
			if _, e = l.run(ctx, "link", "delete", "dev", s.Name); e != nil {
				return e
			}
		}
	}
	exists, e := l.nftTableExists(ctx, hostTable(s))
	if e != nil {
		return e
	}
	if exists {
		_, e = l.nftRun(ctx, nil, "delete", "table", "inet", hostTable(s))
	}
	if e != nil {
		return e
	}
	if len(s.NAT) > 0 {
		return deleteOwnedConntrack(ctx, hostNATLabel(s, token), func(f conntrack.Flow) bool { return hostNATFlow(s, f) })
	}
	return nil
}
func (l *Linux) enableHostNetworks(directory string) error {
	if l.nft == "" {
		return errors.New("host networks require kernel guard")
	}
	l.hostNetworks = true
	l.hostDirectory = directory
	path, e := exec.LookPath("dnsmasq")
	if e == nil {
		if _, e = exec.LookPath("systemd-run"); e == nil {
			l.dnsmasq = path
		}
	}
	return nil
}
func hostError(name string, e error) error { return fmt.Errorf("%s: %w", name, e) }

func hostNATLabel(s HostSpec, token string) []byte {
	return natLabel(NATSpec{Overlay: s.Name, Interface: "host-network", Family: "ipv4"}, token)
}
func hostLabelWrite(s HostSpec, token string) any {
	return nftObject{"mangle": nftObject{"key": nftObject{"ct": nftObject{"key": "label"}}, "value": labelExpression(hostNATLabel(s, token))}}
}
func hostNATFlow(s HostSpec, f conntrack.Flow) bool {
	for _, n := range s.NAT {
		if n.Kind == "dnat" {
			proto := uint8(6)
			if n.Protocol == "udp" {
				proto = 17
			}
			if f.TupleOrig.IP.DestinationAddress.String() == n.Destination && f.TupleOrig.Proto.Protocol == proto && f.TupleOrig.Proto.DestinationPort == n.Port && f.TupleReply.IP.SourceAddress.String() == n.ToAddress && f.TupleReply.Proto.SourcePort == n.ToPort {
				return true
			}
		} else if addressCovered([]string{n.Source}, f.TupleOrig.IP.SourceAddress) && f.Status.SrcNAT() {
			return true
		}
	}
	return false
}
