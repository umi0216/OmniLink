//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/model"
)

// Linux changes only newly allocated ol-* interfaces, private route tables and
// explicit destination rules, with optional owned-interface kernel guards.
// No shell, sysctl, user firewall, DNS or main-table writes.
type Linux struct {
	hostNamespacePath string // internal isolated-test override; never supplied by API
	hostNetworks      bool
	hostDirectory     string
	dnsmasq           string

	uid         int
	ip          string
	nft         string
	siteRouting bool
	siteNAT     bool
	capture     bool
	dnsCapture  bool
}

var interfaceName = regexp.MustCompile(`^ol-[a-z0-9-]{1,12}$`)

func NewLinux(uid int) (*Linux, error) {
	if uid <= 0 {
		return nil, errors.New("network devices require a non-root service UID")
	}
	path, err := exec.LookPath("ip")
	if err != nil {
		return nil, err
	}
	return &Linux{uid: uid, ip: path}, nil
}
func (l *Linux) Capabilities(context.Context) []Capability {
	_, err := os.Stat("/dev/net/tun")
	return []Capability{{Kind: HostNetwork, Available: l.hostNetworks, Reason: "owned VLAN/bridge, IP addresses, zones, NAT and iptables rule translation"}, {Kind: Kind("dhcp"), Available: l.hostNetworks && l.dnsmasq != "", Reason: "DHCPv4 on owned LAN interfaces; requires dnsmasq and systemd"}, {Kind: TUN, Available: err == nil}, {Kind: TAP, Available: err == nil}, {Kind: Route, Available: true}, {Kind: Rule, Available: true}, {Kind: Firewall, Available: l.nft != "", Reason: guardReason(l.nft)}, {Kind: Forwarding, Available: l.siteRouting, Reason: "scoped physical interface forwarding"}, {Kind: NAT, Available: l.siteNAT, Reason: "scoped LAN masquerade; exact owned conntrack cleanup"}, {Kind: Kind("selection"), Available: l.nft != "", Reason: "bounded destination selection with source preservation"}, {Kind: Kind("capture"), Available: l.capture, Reason: "dual-stack local default capture with explicit management bypass"}, {Kind: DNS, Available: l.dnsCapture, Reason: "dual-stack local DNS capture; expiring authorization"}}
}
func spec[T any](r Resource) (T, error) {
	var s T
	d := json.NewDecoder(bytes.NewReader(r.Spec))
	d.DisallowUnknownFields()
	err := d.Decode(&s)
	if err == nil {
		if d.Decode(new(any)) != io.EOF {
			err = errors.New("expected one resource spec")
		}
	}
	return s, err
}
func prefix(s string) (netip.Prefix, error) {
	p, e := netip.ParsePrefix(s)
	if e != nil || p.Addr().Is4In6() || p != p.Masked() || p.String() != s {
		return netip.Prefix{}, errors.New("expected canonical IP prefix")
	}
	return p, nil
}
func privateTable(n int) bool { return n >= 20000 && n <= 29999 }
func (l *Linux) Validate(r Request) error {
	if _, ok := hostResource(r); ok {
		return l.validateHost(r)
	}
	if err := ValidateRequest(r); err != nil {
		return err
	}
	if res, ok := DNSResource(r.Resources); ok {
		if !l.dnsCapture || l.nft == "" {
			return errors.New("DNS capture requires explicit helper opt-in")
		}
		if _, err := spec[DNSSpec](res); err != nil {
			return err
		}
		return ValidateDNSRequest(r, l.uid)
	}
	if err := l.validateCapture(r); err != nil {
		return err
	}
	if err := validateSelectionSpec(r, l.uid); err != nil {
		return err
	}
	interfaces := map[string]bool{}
	mtus := map[string]int{}
	tables := map[int]RouteSpec{}
	rules := map[int]bool{}
	stage := 0
	guards := map[string]bool{}
	bypassPriority := map[string]int{}
	forwarding := map[string]bool{}
	nats := map[string]bool{}
	for _, v := range r.Resources {
		switch v.Kind {
		case TUN, TAP:
			s, e := spec[InterfaceSpec](v)
			if e != nil {
				return e
			}
			if stage != 0 || !interfaceName.MatchString(s.Name) || s.Name == "ol-exit" || interfaces[s.Name] || s.MTU < 576 || s.MTU > 9000 || len(s.Addresses) > 16 {
				return errors.New("invalid, repeated or unordered managed interface")
			}
			if s.MAC != "" {
				if _, e := model.CanonicalMAC(s.MAC); e != nil || v.Kind != TAP {
					return errors.New("fixed MAC requires TAP")
				}
			}
			if s.Forward && (!r.Mesh || !r.KernelGuard || v.Kind != TUN) {
				return errors.New("forwarding requires guarded Mesh TUN")
			}
			addresses := map[string]bool{}
			for _, a := range s.Addresses {
				p, e := netip.ParsePrefix(a)
				if e != nil || p.Addr().Is4In6() || p.String() != a || p.Addr().IsLinkLocalUnicast() || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() || addresses[a] {
					return errors.New("invalid interface IP address")
				}
				if p.Addr().Is6() && s.MTU < 1280 {
					return errors.New("IPv6 requires MTU at least 1280")
				}
				addresses[a] = true
			}
			interfaces[s.Name] = true
			mtus[s.Name] = s.MTU
		case Firewall:
			s, e := spec[GuardSpec](v)
			if e != nil {
				return e
			}
			if l.nft == "" || !r.KernelGuard || stage > 1 || !interfaces[s.Interface] || guards[s.Interface] {
				return errors.New("guard requires opt-in and an owned interface before routes")
			}
			if e = ValidateGuard(s); e != nil {
				return e
			}
			for _, i := range r.Resources {
				if i.Kind == TUN || i.Kind == TAP {
					iface, _ := spec[InterfaceSpec](i)
					if iface.Name == s.Interface {
						if (i.Kind == TAP) != (s.Frame != nil) {
							return errors.New("guard semantics do not match interface")
						}
						if s.Frame != nil && (iface.MAC != s.Frame.LocalMAC || iface.MTU != 1280 || iface.Forward) {
							return errors.New("frame gate requires owned MAC and local TAP")
						}
					}
				}
			}
			guards[s.Interface] = true
			stage = 1
		case Route:
			s, e := spec[RouteSpec](v)
			if e != nil {
				return e
			}
			if stage > 2 || !privateTable(s.Table) || len(s.Routes) == 0 || len(s.Routes) > 64 {
				return errors.New("invalid or unordered private route table")
			}
			stage = 2
			if _, ok := tables[s.Table]; ok {
				return errors.New("duplicate route table")
			}
			seen := map[string]bool{}
			for _, route := range s.Routes {
				p, e := prefix(route.Destination)
				if e != nil || p.Bits() == 0 && r.Capture == nil {
					return errors.New("default routing requires a separate management-bypass plan")
				}
				if route.Metric < 1 || route.Metric > 65535 || (route.Blackhole && route.Interface != "") || (!route.Blackhole && !interfaces[route.Interface]) {
					return errors.New("route must use an owned interface or blackhole")
				}
				if route.Source != "" {
					a, err := netip.ParseAddr(route.Source)
					if err != nil || a.Is4In6() || a.Is6() != p.Addr().Is6() || route.Blackhole {
						return errors.New("invalid preferred source")
					}
					found := false
					for _, v := range r.Resources {
						if v.Kind != TUN && v.Kind != TAP {
							continue
						}
						i, _ := spec[InterfaceSpec](v)
						if i.Name != route.Interface {
							continue
						}
						for _, text := range i.Addresses {
							v, _ := netip.ParsePrefix(text)
							if v.Addr() == a {
								found = true
							}
						}
					}
					if !found {
						return errors.New("route source must belong to its owned TUN")
					}
				}
				k := route.Destination + ":" + strconv.Itoa(route.Metric)
				if seen[k] {
					return errors.New("duplicate route destination/metric")
				}
				seen[k] = true
				if !route.Blackhole {
					if p.Addr().Is6() && mtus[route.Interface] < 1280 {
						return errors.New("IPv6 route requires interface MTU at least 1280")
					}
					guard := false
					for _, other := range s.Routes {
						if other.Blackhole && other.Destination == route.Destination && other.Metric > route.Metric {
							guard = true
						}
					}
					if !guard {
						return errors.New("each forwarding route requires an explicit blackhole fallback")
					}
				}
			}
			tables[s.Table] = s
		case Rule:
			if stage > 3 {
				return errors.New("PBR must precede physical forwarding")
			}
			s, e := spec[RuleSpec](v)
			if e != nil {
				return e
			}
			stage = 3
			if s.Mesh != r.Mesh || s.Mesh && s.BypassService {
				return errors.New("invalid Mesh routing intent")
			}
			if s.Source != "" {
				p, err := prefix(s.Source)
				if err != nil || p.Bits() == 0 || familyOf(s.Source) != ruleFamily(s) {
					return errors.New("invalid source PBR selector")
				}
			}
			if (s.Mesh || s.BypassService) && (s.Source != "" || s.UID != nil) {
				return errors.New("Mesh and underlay bypass rules cannot carry traffic selectors")
			}
			if s.UID != nil && (*s.UID == ^uint32(0) || uint64(*s.UID) == uint64(l.uid)) {
				return errors.New("invalid or reserved service UID selector")
			}
			family := ruleFamily(s)
			if family == "" {
				return errors.New("invalid rule family")
			}
			if s.BypassService {
				if s.BypassDestination || s.LocalOnly {
					return errors.New("ambiguous service bypass selector")
				}
				if bypassPriority[family] != 0 || s.Table != 254 || s.Destination != "" || !privateTable(s.Priority) || rules[s.Priority] {
					return errors.New("invalid service traffic bypass")
				}
				bypassPriority[family] = s.Priority
				rules[s.Priority] = true
				continue
			}
			p, e := prefix(s.Destination)
			sourceCapture := r.Capture != nil && r.Capture.Scope == "sources" && s.Source != ""
			if !s.Mesh && !sourceCapture && (bypassPriority[family] == 0 || s.Priority <= bypassPriority[family]) {
				return errors.New("PBR requires a preceding service-UID bypass")
			}
			if e != nil || p.Bits() == 0 && r.Capture == nil || !privateTable(s.Priority) || rules[s.Priority] {
				return errors.New("invalid, default or repeated PBR selector")
			}
			if s.BypassDestination {
				rules[s.Priority] = true
				continue
			}
			table, ok := tables[s.Table]
			if !ok {
				return errors.New("PBR must reference a table in this plan")
			}
			covered := false
			for _, route := range table.Routes {
				dest, _ := prefix(route.Destination)
				if route.Blackhole && dest.Contains(p.Addr()) && dest.Bits() <= p.Bits() {
					covered = true
				}
			}
			if !covered {
				return errors.New("PBR destination lacks fail-closed coverage")
			}
			rules[s.Priority] = true
		case Forwarding:
			if stage > 4 {
				return errors.New("physical forwarding must precede NAT")
			}
			s, e := spec[ForwardingSpec](v)
			if e != nil {
				return e
			}
			if !l.siteRouting || !r.Mesh || !r.KernelGuard || !guards[s.Overlay] || !interfaces[s.Overlay] {
				return errors.New("site routing requires opt-in and guarded Mesh")
			}
			if e = validateForwarding(s); e != nil {
				return e
			}
			key := s.Interface + ":" + s.Family
			if forwarding[key] {
				return errors.New("duplicate physical forwarding resource")
			}
			forwarding[key] = true
			if e = forwardingCovered(r, s); e != nil {
				return e
			}
			stage = 4
		case NAT:
			s, e := spec[NATSpec](v)
			if e != nil {
				return e
			}
			if !l.siteNAT || !r.Mesh || !r.KernelGuard || nats[natTable(s)] {
				return errors.New("NAT requires opt-in and unique guarded Mesh scope")
			}
			if e = validateNAT(r, s); e != nil {
				return e
			}
			nats[natTable(s)] = true
			stage = 5
		default:
			return fmt.Errorf("unsupported Linux network resource: %s", v.Kind)
		}
	}
	if r.KernelGuard && (len(guards) == 0 || len(guards) != len(interfaces)) {
		return errors.New("each managed interface requires its own kernel guard")
	}
	if r.Mesh {
		if !r.KernelGuard || len(interfaces) != 1 {
			return errors.New("Mesh requires one guarded shared interface")
		}
	}
	return ValidateProviderReturns(r)
}
func (l *Linux) Keys(r Request) []string {
	if res, ok := hostResource(r); ok {
		s, _ := spec[HostSpec](res)
		keys := []string{"interface:" + s.Name}
		if s.Kind == "vlan" {
			keys = append(keys, fmt.Sprintf("vlan:%s:%d", s.Parent, s.VLAN))
		}
		return keys
	}
	keys := selectionKeys(r.Selection)
	if _, ok := DNSResource(r.Resources); ok {
		keys = append(keys, "dns:local-port53")
	}
	if r.Capture != nil && r.Capture.Scope != "sources" {
		keys = append(keys, "capture:local-default")
	}
	for _, v := range r.Resources {
		switch v.Kind {
		case TUN, TAP:
			s, _ := spec[InterfaceSpec](v)
			keys = append(keys, "interface:"+s.Name)
		case Firewall:
			s, _ := spec[GuardSpec](v)
			keys = append(keys, "guard:"+guardTable(s))
		case Forwarding:
			s, _ := spec[ForwardingSpec](v)
			keys = append(keys, "forwarding:"+s.Interface+":"+s.Family)
		case NAT:
			s, _ := spec[NATSpec](v)
			keys = append(keys, "nat:"+natTable(s))
		case Route:
			s, _ := spec[RouteSpec](v)
			keys = append(keys, fmt.Sprint("table:", s.Table))
		case Rule:
			s, _ := spec[RuleSpec](v)
			keys = append(keys, fmt.Sprint("priority:", s.Priority))
		}
	}
	return keys
}

type limitedOutput struct{ bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 4<<20 {
		return 0, errors.New("network command output limit")
	}
	return b.Buffer.Write(p)
}
func (l *Linux) run(parent context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.ip, args...)
	cmd.WaitDelay = 200 * time.Millisecond
	var out, stderr limitedOutput
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if e := cmd.Run(); e != nil {
		return nil, fmt.Errorf("ip %s: %w (%s)", strings.Join(args, " "), e, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

type linkRecord struct {
	MAC   string   `json:"address"`
	Name  string   `json:"ifname"`
	Alias string   `json:"ifalias"`
	MTU   int      `json:"mtu"`
	Flags []string `json:"flags"`
	Info  struct {
		Kind string `json:"info_kind"`
		Data struct {
			Type    string `json:"type"`
			User    any    `json:"user"`
			Persist bool   `json:"persist"`
		} `json:"info_data"`
	} `json:"linkinfo"`
}
type routeRecord struct {
	Source     string          `json:"prefsrc"`
	Family     string          `json:"-"`
	Preference string          `json:"pref"`
	Unknown    bool            `json:"-"`
	Flags      []string        `json:"flags"`
	Dst        string          `json:"dst"`
	Dev        string          `json:"dev"`
	Table      any             `json:"table"`
	Protocol   any             `json:"protocol"`
	Type       string          `json:"type"`
	Metric     int             `json:"metric"`
	Gateway    string          `json:"gateway"`
	Nexthops   json.RawMessage `json:"nexthops"`
}
type ruleRecord struct {
	Family   string          `json:"-"`
	Unknown  bool            `json:"-"`
	UIDStart *int            `json:"uid_start"`
	UIDEnd   *int            `json:"uid_end"`
	DstLen   *int            `json:"dstlen"`
	SrcLen   *int            `json:"srclen"`
	Priority int             `json:"priority"`
	Table    any             `json:"table"`
	Protocol any             `json:"protocol"`
	Src      string          `json:"src"`
	Dst      string          `json:"dst"`
	Fwmark   any             `json:"fwmark"`
	IIF      string          `json:"iif"`
	OIF      string          `json:"oif"`
	IPProto  any             `json:"ipproto"`
	UID      json.RawMessage `json:"uidrange"`
	Sport    any             `json:"sport"`
	Dport    any             `json:"dport"`
	Suppress any             `json:"suppress_prefixlength"`
	Flags    []string        `json:"flags"`
	Action   string          `json:"action"`
}

func queryRows[T any](ctx context.Context, l *Linux, args ...string) ([]T, error) {
	b, e := l.run(ctx, args...)
	if e != nil {
		return nil, e
	}
	var v []T
	e = json.Unmarshal(b, &v)
	return v, e
}
func number(v any, n int) bool { return fmt.Sprint(v) == strconv.Itoa(n) }
func (l *Linux) links(ctx context.Context) ([]linkRecord, error) {
	return queryRows[linkRecord](ctx, l, "-N", "-d", "-j", "link", "show")
}
func familyFlag(family string) string {
	if family == "ipv6" {
		return "-6"
	}
	return "-4"
}
func (l *Linux) routes(ctx context.Context) ([]routeRecord, error) {
	var all []routeRecord
	for _, f := range []string{"ipv4", "ipv6"} {
		rows, err := queryRows[routeRecord](ctx, l, "-N", familyFlag(f), "-j", "route", "show", "table", "all")
		if err != nil {
			return nil, err
		}
		for i := range rows {
			rows[i].Family = f
		}
		all = append(all, rows...)
	}
	return all, nil
}
func (l *Linux) rules(ctx context.Context) ([]ruleRecord, error) {
	var all []ruleRecord
	for _, f := range []string{"ipv4", "ipv6"} {
		rows, err := queryRows[ruleRecord](ctx, l, "-N", familyFlag(f), "-j", "rule", "show")
		if err != nil {
			return nil, err
		}
		for i := range rows {
			rows[i].Family = f
		}
		all = append(all, rows...)
	}
	return all, nil
}
func (l *Linux) Check(ctx context.Context, r Request) error {
	if _, ok := hostResource(r); ok {
		return l.checkHost(ctx, r)
	}
	if e := l.Validate(r); e != nil {
		return e
	}
	if res, ok := DNSResource(r.Resources); ok {
		exists, err := l.nftTableExists(ctx, dnsTable)
		if err != nil {
			return err
		}
		if exists {
			return errors.New("DNS capture already exists")
		}
		s, _ := spec[DNSSpec](res)
		if err := l.checkDNSListeners(ctx, s); err != nil {
			return err
		}
		var commands []nftObject
		for _, object := range dnsObjects(s, "plan-only", l.uid) {
			commands = append(commands, nftObject{"add": object})
		}
		input, _ := json.Marshal(nftObject{"nftables": commands})
		_, err = l.nftRun(ctx, input, "-c", "-j", "-f", "-")
		return err
	}
	if err := l.checkCaptureManagement(ctx, r); err != nil {
		return err
	}
	if r.Mesh {
		if err := l.checkMeshPhysical(ctx, r); err != nil {
			return err
		}
	}
	links, e := l.links(ctx)
	if e != nil {
		return e
	}
	routes, e := l.routes(ctx)
	if e != nil {
		return e
	}
	rules, e := l.rules(ctx)
	if e != nil {
		return e
	}
	if r.Selection != nil {
		for _, rule := range rules {
			if rule.Priority >= r.Selection.Priority && rule.Priority < r.Selection.Priority+r.Selection.Capacity {
				return errors.New("destination selection priority window is in use")
			}
		}
	}
	type addr struct {
		Local string `json:"local"`
	}
	existing, e := queryRows[struct {
		Addresses []addr `json:"addr_info"`
	}](ctx, l, "-j", "address", "show")
	if e != nil {
		return e
	}
	for _, v := range r.Resources {
		switch v.Kind {
		case TUN, TAP:
			s, _ := spec[InterfaceSpec](v)
			for _, a := range s.Addresses {
				want, _ := netip.ParsePrefix(a)
				for _, iface := range existing {
					for _, old := range iface.Addresses {
						if old.Local == want.Addr().String() {
							return errors.New("interface IP is already assigned")
						}
					}
				}
			}
			for _, x := range links {
				if x.Name == s.Name {
					return errors.New("interface exists outside this transaction")
				}
			}
		case Forwarding:
			s, _ := spec[ForwardingSpec](v)
			if e := l.checkForwarding(ctx, s); e != nil {
				return e
			}
		case NAT:
			s, _ := spec[NATSpec](v)
			if e := l.checkNAT(ctx, s); e != nil {
				return e
			}
		case Firewall:
			s, _ := spec[GuardSpec](v)
			exists, e := l.guardExists(ctx, s)
			if e != nil {
				return e
			}
			if exists {
				return errors.New("kernel guard table already exists")
			}
		case Route:
			s, _ := spec[RouteSpec](v)
			for _, x := range routes {
				if number(x.Table, s.Table) {
					return errors.New("route table already in use")
				}
			}
			for _, x := range rules {
				if number(x.Table, s.Table) {
					return errors.New("route table referenced by an existing policy")
				}
			}
		case Rule:
			s, _ := spec[RuleSpec](v)
			for _, x := range rules {
				if x.Priority == s.Priority {
					return errors.New("PBR priority already in use")
				}
			}
		}
	}
	return nil
}
func tag(token string) string { return "omnilink:" + token }
func routeArgs(action string, table int, r RouteEntry) []string {
	a := []string{familyFlag(familyOf(r.Destination)), "route", action}
	if r.Blackhole {
		a = append(a, "blackhole")
	}
	a = append(a, r.Destination, "table", strconv.Itoa(table), "proto", "242", "metric", strconv.Itoa(r.Metric))
	if r.Interface != "" {
		a = append(a, "dev", r.Interface)
	}
	if r.Source != "" {
		a = append(a, "src", r.Source)
	}
	return a
}
func (l *Linux) ruleArgs(action string, s RuleSpec) []string {
	if s.BypassService {
		return []string{familyFlag(ruleFamily(s)), "rule", action, "priority", strconv.Itoa(s.Priority), "uidrange", fmt.Sprintf("%d-%d", l.uid, l.uid), "lookup", "main", "protocol", "242"}
	}
	a := []string{familyFlag(ruleFamily(s)), "rule", action, "priority", strconv.Itoa(s.Priority), "to", s.Destination}
	if s.LocalOnly {
		a = append(a, "iif", "lo")
	}
	if s.Source != "" {
		a = append(a, "from", s.Source)
	}
	if s.UID != nil {
		a = append(a, "uidrange", fmt.Sprintf("%d-%d", *s.UID, *s.UID))
	}
	return append(a, "lookup", strconv.Itoa(s.Table), "protocol", "242")
}
func (l *Linux) Create(ctx context.Context, _ Owner, token string, r Resource) error {
	if r.Kind == HostNetwork {
		return l.createHost(ctx, token, r)
	}
	if r.Kind == destinationSelection {
		return l.writeSelectedRule(ctx, r, false)
	}
	run := func(args ...string) error { _, e := l.run(ctx, args...); return e }
	switch r.Kind {
	case DNS:
		s, err := spec[DNSSpec](r)
		if err != nil {
			return err
		}
		return l.createNFTObjects(ctx, dnsObjects(s, token, l.uid))
	case NAT:
		s, err := spec[NATSpec](r)
		if err != nil {
			return err
		}
		return l.createNFTObjects(ctx, natObjects(s, token))
	case Forwarding:
		return l.createForwarding(ctx, token, r)
	case Firewall:
		return l.createGuard(ctx, token, r)
	case TUN, TAP:
		s, _ := spec[InterfaceSpec](r)
		// Keep the device ephemeral until it is tagged and configured. A crash
		// before persistence closes this FD and the kernel removes the device.
		// EXCL prevents adopting a device created between Check and Create.
		fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		defer unix.Close(fd)
		req, e := unix.NewIfreq(s.Name)
		if e != nil {
			return e
		}
		mode := uint16(unix.IFF_TUN)
		if r.Kind == TAP {
			mode = unix.IFF_TAP
		}
		req.SetUint16(mode | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
		if e = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); e != nil {
			return e
		}
		if e = unix.IoctlSetInt(fd, unix.TUNSETOWNER, l.uid); e != nil {
			return e
		}
		if e = initializeInterface(ctx, s.Name); e != nil {
			return e
		}
		if s.MAC != "" {
			if e = run("link", "set", "dev", s.Name, "address", s.MAC); e != nil {
				return e
			}
		}
		if e = run("link", "set", "dev", s.Name, "addrgenmode", "none"); e != nil {
			return e
		}
		if e = run("link", "set", "dev", s.Name, "alias", tag(token), "mtu", strconv.Itoa(s.MTU), "up"); e != nil {
			return e
		}
		for _, a := range s.Addresses {
			args := []string{familyFlag(familyOf(a)), "address", "add", a, "dev", s.Name, "noprefixroute"}
			if familyOf(a) == "ipv6" {
				args = append(args, "nodad")
			}
			if e = run(args...); e != nil {
				return e
			}
		}
		if e = l.setForward(s); e != nil {
			return e
		}
		return unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1)
	case Route:
		s, _ := spec[RouteSpec](r)
		// Install discard guards before forwarding routes, regardless of input order.
		for _, blackhole := range []bool{true, false} {
			for _, x := range s.Routes {
				if x.Blackhole == blackhole {
					if e := run(routeArgs("add", s.Table, x)...); e != nil {
						return e
					}
				}
			}
		}
	case Rule:
		s, _ := spec[RuleSpec](r)
		return run(l.ruleArgs("add", s)...)
	default:
		return errors.New("unsupported network mutation")
	}
	return nil
}
func routeMatches(x routeRecord, s RouteEntry) bool {
	if x.Unknown || x.Family != "" && x.Family != familyOf(s.Destination) || x.Preference != "" && x.Preference != "medium" {
		return false
	}
	for _, flag := range x.Flags {
		if flag != "linkdown" {
			return false
		}
	}
	dst := x.Dst
	if dst == "default" {
		dst = "0.0.0.0/0"
		if familyOf(s.Destination) == "ipv6" {
			dst = "::/0"
		}
	}
	if !strings.Contains(dst, "/") {
		if familyOf(s.Destination) == "ipv6" {
			dst += "/128"
		} else {
			dst += "/32"
		}
	}
	// Linux reports its implicit discard device as lo for IPv6 blackholes.
	// Only this exact kernel representation is equivalent to an omitted device.
	if familyOf(s.Destination) == "ipv6" && s.Blackhole && s.Interface == "" && x.Dev == "lo" && (x.Type == "blackhole" || x.Type == "6") {
		x.Dev = ""
	}
	return x.Source == s.Source && dst == s.Destination && x.Dev == s.Interface && (x.Type == "blackhole" || x.Type == "6") == s.Blackhole && (x.Type == "" || x.Type == "unicast" || x.Type == "blackhole" || x.Type == "1" || x.Type == "6") && x.Metric == s.Metric && number(x.Protocol, 242) && x.Gateway == "" && len(x.Nexthops) == 0
}
func (l *Linux) ruleMatches(x ruleRecord, s RuleSpec) bool {
	if x.Family != "" && x.Family != ruleFamily(s) || x.Unknown {
		return false
	}
	if s.UID != nil {
		if x.UIDStart == nil || x.UIDEnd == nil || uint64(*x.UIDStart) != uint64(*s.UID) || uint64(*x.UIDEnd) != uint64(*s.UID) {
			return false
		}
		x.UIDStart, x.UIDEnd = nil, nil
	}
	sourceMatches := (x.Src == "all" || x.Src == "0.0.0.0/0" && ruleFamily(s) == "ipv4" || x.Src == "::/0" && ruleFamily(s) == "ipv6") && (x.SrcLen == nil || *x.SrcLen == 0)
	if s.Source != "" {
		source := x.Src
		if !strings.Contains(source, "/") {
			bits := 32
			if ruleFamily(s) == "ipv6" {
				bits = 128
			}
			if x.SrcLen != nil {
				bits = *x.SrcLen
			}
			source += "/" + strconv.Itoa(bits)
		}
		sourceMatches = source == s.Source
	}
	if s.BypassService {
		if x.UIDStart == nil || x.UIDEnd == nil || *x.UIDStart != l.uid || *x.UIDEnd != l.uid || x.Dst != "" {
			return false
		}
		x.UIDStart = nil
		x.UIDEnd = nil
		x.Dst = "0.0.0.0/0"
		s.Destination = "0.0.0.0/0"
		if ruleFamily(s) == "ipv6" {
			x.Dst, s.Destination = "::/0", "::/0"
		}
	}
	if s.LocalOnly {
		if x.IIF != "lo" {
			return false
		}
		x.IIF = ""
	}
	dst := x.Dst
	if dst == "" && (s.Destination == "0.0.0.0/0" || s.Destination == "::/0") {
		dst = s.Destination
	}
	if x.DstLen != nil && !strings.Contains(dst, "/") {
		dst += "/" + strconv.Itoa(*x.DstLen)
	}
	if !strings.Contains(dst, "/") {
		if familyOf(s.Destination) == "ipv6" {
			dst += "/128"
		} else {
			dst += "/32"
		}
	}
	return x.Priority == s.Priority && number(x.Table, s.Table) && number(x.Protocol, 242) && sourceMatches && dst == s.Destination && x.Fwmark == nil && x.IIF == "" && x.OIF == "" && x.IPProto == nil && len(x.UID) == 0 && x.UIDStart == nil && x.UIDEnd == nil && x.Sport == nil && x.Dport == nil && x.Suppress == nil && len(x.Flags) == 0 && (x.Action == "" || x.Action == "to_tbl")
}
func (l *Linux) inspect(ctx context.Context, token string, r Resource, complete bool) error {
	if r.Kind == HostNetwork {
		return l.inspectHost(ctx, token, r, complete)
	}
	if r.Kind == destinationSelection {
		_, err := l.inspectSelectedRule(ctx, r, complete)
		return err
	}
	switch r.Kind {
	case DNS:
		return l.inspectDNS(ctx, token, r, complete)
	case NAT:
		s, err := spec[NATSpec](r)
		if err != nil {
			return err
		}
		return l.inspectNFTObjects(ctx, natTable(s), "", natObjects(s, token), complete)
	case Forwarding:
		return l.inspectForwarding(ctx, token, r, complete)
	case Firewall:
		return l.inspectGuard(ctx, token, r, complete)
	case TUN, TAP:
		s, _ := spec[InterfaceSpec](r)
		rows, e := l.links(ctx)
		if e != nil {
			return e
		}
		for _, x := range rows {
			if x.Name != s.Name {
				continue
			}
			if x.Alias != tag(token) || x.Info.Kind != "tun" || x.Info.Data.Type != string(r.Kind) || (complete && !x.Info.Data.Persist) {
				return errors.New("interface ownership changed")
			}
			if x.MTU != s.MTU || !slices.Contains(x.Flags, "UP") || s.MAC != "" && x.MAC != s.MAC {
				return errors.New("interface configuration changed")
			}
			if complete {
				if err := l.checkForward(s); err != nil {
					return err
				}
			}
			return l.checkAddresses(ctx, s, complete)
		}
	case Route:
		s, _ := spec[RouteSpec](r)
		rows, e := l.routes(ctx)
		if e != nil {
			return e
		}
		count := 0
		for _, x := range rows {
			if !number(x.Table, s.Table) {
				continue
			}
			matched := false
			for _, want := range s.Routes {
				if routeMatches(x, want) {
					matched = true
					break
				}
			}
			if !matched {
				return errors.New("route table contains external changes")
			}
			count++
		}
		if !complete || count == len(s.Routes) {
			return nil
		}
	case Rule:
		s, _ := spec[RuleSpec](r)
		rows, e := l.rules(ctx)
		if e != nil {
			return e
		}
		count := 0
		for _, x := range rows {
			if x.Priority != s.Priority {
				continue
			}
			if !l.ruleMatches(x, s) {
				return errors.New("PBR priority contains external changes")
			}
			count++
		}
		if count > 1 {
			return errors.New("duplicate external PBR rule")
		}
		if !complete || count == 1 {
			return nil
		}
	default:
		return errors.New("unsupported network verification")
	}
	if complete {
		return errors.New("managed network resource is missing")
	}
	return nil
}
func (l *Linux) checkAddresses(ctx context.Context, s InterfaceSpec, complete bool) error {
	type address struct {
		Local  string `json:"local"`
		Prefix int    `json:"prefixlen"`
		Family string `json:"family"`
	}
	rows, e := queryRows[struct {
		Addresses []address `json:"addr_info"`
	}](ctx, l, "-j", "address", "show", "dev", s.Name)
	if e != nil {
		return e
	}
	count := 0
	for _, row := range rows {
		for _, a := range row.Addresses {
			value := fmt.Sprintf("%s/%d", a.Local, a.Prefix)
			if !slices.Contains(s.Addresses, value) {
				return errors.New("interface contains external addresses")
			}
			count++
		}
	}
	if complete && count != len(s.Addresses) {
		return errors.New("managed interface address missing")
	}
	return nil
}
func (l *Linux) Verify(ctx context.Context, _ Owner, token string, r Resource) error {
	return l.inspect(ctx, token, r, true)
}
func (l *Linux) Remove(ctx context.Context, _ Owner, token string, r Resource) error {
	if r.Kind == HostNetwork {
		return l.removeHost(ctx, token, r)
	}
	if r.Kind == destinationSelection {
		exists, err := l.inspectSelectedRule(ctx, r, false)
		if err != nil || !exists {
			return err
		}
		return l.writeSelectedRule(ctx, r, true)
	}
	if r.Kind == DNS {
		return l.removeDNS(ctx, token, r)
	}
	if r.Kind == NAT {
		return l.removeNAT(ctx, token, r)
	}
	if r.Kind == Forwarding {
		return l.removeForwarding(ctx, token, r)
	}
	if e := l.inspect(ctx, token, r, false); e != nil {
		return e
	}
	switch r.Kind {
	case Firewall:
		return l.removeGuard(ctx, token, r)
	case TUN, TAP:
		s, _ := spec[InterfaceSpec](r)
		links, e := l.links(ctx)
		if e != nil {
			return e
		}
		exists := false
		for _, x := range links {
			if x.Name == s.Name {
				exists = true
			}
		}
		if !exists {
			return nil
		}
		rows, e := l.routes(ctx)
		if e != nil {
			return e
		}
		for _, x := range rows {
			if x.Dev == s.Name && !number(x.Table, 255) && fmt.Sprint(x.Table) != "local" {
				return errors.New("managed interface still referenced by a route")
			}
		}
		_, e = l.run(ctx, "tuntap", "del", "dev", s.Name, "mode", string(r.Kind))
		if e != nil {
			return e
		}
		remaining, e := l.links(ctx)
		if e != nil {
			return e
		}
		for _, x := range remaining {
			if x.Name == s.Name {
				return errors.New("interface remains open; stop its packet worker before recovery")
			}
		}
		return nil
	case Route:
		s, _ := spec[RouteSpec](r)
		rows, e := l.routes(ctx)
		if e != nil {
			return e
		}
		// Remove forwarding entries before their fail-closed guards.
		for _, blackhole := range []bool{false, true} {
			for _, want := range s.Routes {
				if want.Blackhole != blackhole {
					continue
				}
				for _, x := range rows {
					if number(x.Table, s.Table) && routeMatches(x, want) {
						if _, e = l.run(ctx, routeArgs("del", s.Table, want)...); e != nil {
							return e
						}
					}
				}
			}
		}
	case Rule:
		s, _ := spec[RuleSpec](r)
		rows, e := l.rules(ctx)
		if e != nil {
			return e
		}
		for _, x := range rows {
			if x.Priority == s.Priority {
				_, e = l.run(ctx, l.ruleArgs("del", s)...)
				return e
			}
		}
	}
	return nil
}

func (v *routeRecord) UnmarshalJSON(b []byte) error {
	type plain routeRecord
	var p plain
	if e := json.Unmarshal(b, &p); e != nil {
		return e
	}
	*v = routeRecord(p)
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(b, &fields); e != nil {
		return e
	}
	for key := range fields {
		switch key {
		case "type", "dst", "dev", "table", "protocol", "scope", "metric", "flags", "pref", "prefsrc":
		default:
			v.Unknown = true
		}
	}
	return nil
}
func (v *ruleRecord) UnmarshalJSON(b []byte) error {
	type plain ruleRecord
	var p plain
	if e := json.Unmarshal(b, &p); e != nil {
		return e
	}
	*v = ruleRecord(p)
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(b, &fields); e != nil {
		return e
	}
	for key := range fields {
		switch key {
		case "priority", "src", "srclen", "dst", "dstlen", "table", "protocol", "flags", "uid_start", "uid_end", "iif":
		default:
			v.Unknown = true
		}
	}
	return nil
}
