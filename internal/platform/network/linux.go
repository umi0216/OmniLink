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
)

// Linux changes only newly allocated ol-* interfaces, private route tables and
// explicit destination rules. No shell, sysctl, firewall, DNS or main-table writes.
type Linux struct {
	uid int
	ip  string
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
	return []Capability{{Kind: TUN, Available: err == nil}, {Kind: TAP, Available: err == nil}, {Kind: Route, Available: true}, {Kind: Rule, Available: true}, {Kind: Firewall, Reason: "disabled"}, {Kind: NAT, Reason: "disabled"}, {Kind: DNS, Reason: "not implemented"}}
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
	if e != nil || !p.Addr().Is4() || p != p.Masked() {
		return netip.Prefix{}, errors.New("expected canonical IPv4 prefix")
	}
	return p, nil
}
func privateTable(n int) bool { return n >= 20000 && n <= 29999 }
func (l *Linux) Validate(r Request) error {
	if err := ValidateRequest(r); err != nil {
		return err
	}
	interfaces := map[string]bool{}
	tables := map[int]RouteSpec{}
	rules := map[int]bool{}
	stage := 0
	bypassPriority := 0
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
			addresses := map[string]bool{}
			for _, a := range s.Addresses {
				p, e := netip.ParsePrefix(a)
				if e != nil || !p.Addr().Is4() || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() || addresses[a] {
					return errors.New("invalid interface IPv4 address")
				}
				addresses[a] = true
			}
			interfaces[s.Name] = true
		case Route:
			s, e := spec[RouteSpec](v)
			if e != nil {
				return e
			}
			if stage > 1 || !privateTable(s.Table) || len(s.Routes) == 0 || len(s.Routes) > 64 {
				return errors.New("invalid or unordered private route table")
			}
			stage = 1
			if _, ok := tables[s.Table]; ok {
				return errors.New("duplicate route table")
			}
			seen := map[string]bool{}
			for _, route := range s.Routes {
				p, e := prefix(route.Destination)
				if e != nil || p.Bits() == 0 {
					return errors.New("default routing requires a separate management-bypass plan")
				}
				if route.Metric < 1 || route.Metric > 65535 || (route.Blackhole && route.Interface != "") || (!route.Blackhole && !interfaces[route.Interface]) {
					return errors.New("route must use an owned interface or blackhole")
				}
				k := route.Destination + ":" + strconv.Itoa(route.Metric)
				if seen[k] {
					return errors.New("duplicate route destination/metric")
				}
				seen[k] = true
				if !route.Blackhole {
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
			s, e := spec[RuleSpec](v)
			if e != nil {
				return e
			}
			stage = 2
			if s.BypassService {
				if bypassPriority != 0 || s.Table != 254 || s.Destination != "" || !privateTable(s.Priority) || rules[s.Priority] {
					return errors.New("invalid service traffic bypass")
				}
				bypassPriority = s.Priority
				rules[s.Priority] = true
				continue
			}
			p, e := prefix(s.Destination)
			if bypassPriority == 0 || s.Priority <= bypassPriority {
				return errors.New("PBR requires a preceding service-UID bypass")
			}
			if e != nil || p.Bits() == 0 || !privateTable(s.Priority) || rules[s.Priority] {
				return errors.New("invalid, default or repeated PBR selector")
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
		default:
			return fmt.Errorf("unsupported Linux network resource: %s", v.Kind)
		}
	}
	return nil
}
func (l *Linux) Keys(r Request) []string {
	keys := []string{}
	for _, v := range r.Resources {
		switch v.Kind {
		case TUN, TAP:
			s, _ := spec[InterfaceSpec](v)
			keys = append(keys, "interface:"+s.Name)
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
	Unknown  bool            `json:"-"`
	Flags    []string        `json:"flags"`
	Dst      string          `json:"dst"`
	Dev      string          `json:"dev"`
	Table    any             `json:"table"`
	Protocol any             `json:"protocol"`
	Type     string          `json:"type"`
	Metric   int             `json:"metric"`
	Gateway  string          `json:"gateway"`
	Nexthops json.RawMessage `json:"nexthops"`
}
type ruleRecord struct {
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
func (l *Linux) routes(ctx context.Context) ([]routeRecord, error) {
	return queryRows[routeRecord](ctx, l, "-N", "-4", "-j", "route", "show", "table", "all")
}
func (l *Linux) rules(ctx context.Context) ([]ruleRecord, error) {
	return queryRows[ruleRecord](ctx, l, "-N", "-4", "-j", "rule", "show")
}
func (l *Linux) Check(ctx context.Context, r Request) error {
	if e := l.Validate(r); e != nil {
		return e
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
	type addr struct {
		Local string `json:"local"`
	}
	existing, e := queryRows[struct {
		Addresses []addr `json:"addr_info"`
	}](ctx, l, "-4", "-j", "address", "show")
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
	a := []string{"-4", "route", action}
	if r.Blackhole {
		a = append(a, "blackhole")
	}
	a = append(a, r.Destination, "table", strconv.Itoa(table), "proto", "242", "metric", strconv.Itoa(r.Metric))
	if r.Interface != "" {
		a = append(a, "dev", r.Interface)
	}
	return a
}
func (l *Linux) ruleArgs(action string, s RuleSpec) []string {
	if s.BypassService {
		return []string{"-4", "rule", action, "priority", strconv.Itoa(s.Priority), "uidrange", fmt.Sprintf("%d-%d", l.uid, l.uid), "lookup", "main", "protocol", "242"}
	}
	return []string{"-4", "rule", action, "priority", strconv.Itoa(s.Priority), "to", s.Destination, "lookup", strconv.Itoa(s.Table), "protocol", "242"}
}
func (l *Linux) Create(ctx context.Context, _ Owner, token string, r Resource) error {
	run := func(args ...string) error { _, e := l.run(ctx, args...); return e }
	switch r.Kind {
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
		if e = run("link", "set", "dev", s.Name, "alias", tag(token), "mtu", strconv.Itoa(s.MTU), "up"); e != nil {
			return e
		}
		for _, a := range s.Addresses {
			if e = run("-4", "address", "add", a, "dev", s.Name, "noprefixroute"); e != nil {
				return e
			}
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
	if x.Unknown {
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
	}
	if !strings.Contains(dst, "/") {
		dst += "/32"
	}
	return dst == s.Destination && x.Dev == s.Interface && (x.Type == "blackhole" || x.Type == "6") == s.Blackhole && (x.Type == "" || x.Type == "unicast" || x.Type == "blackhole" || x.Type == "1" || x.Type == "6") && x.Metric == s.Metric && number(x.Protocol, 242) && x.Gateway == "" && len(x.Nexthops) == 0
}
func (l *Linux) ruleMatches(x ruleRecord, s RuleSpec) bool {
	if x.Unknown || x.SrcLen != nil && *x.SrcLen != 0 {
		return false
	}
	if s.BypassService {
		if x.UIDStart == nil || x.UIDEnd == nil || *x.UIDStart != l.uid || *x.UIDEnd != l.uid || x.Dst != "" {
			return false
		}
		x.UIDStart = nil
		x.UIDEnd = nil
		x.Dst = "0.0.0.0/0"
		s.Destination = "0.0.0.0/0"
	}
	dst := x.Dst
	if x.DstLen != nil && !strings.Contains(dst, "/") {
		dst += "/" + strconv.Itoa(*x.DstLen)
	}
	if !strings.Contains(dst, "/") {
		dst += "/32"
	}
	return x.Priority == s.Priority && number(x.Table, s.Table) && number(x.Protocol, 242) && (x.Src == "all" || x.Src == "0.0.0.0/0") && dst == s.Destination && x.Fwmark == nil && x.IIF == "" && x.OIF == "" && x.IPProto == nil && len(x.UID) == 0 && x.UIDStart == nil && x.UIDEnd == nil && x.Sport == nil && x.Dport == nil && x.Suppress == nil && len(x.Flags) == 0 && (x.Action == "" || x.Action == "to_tbl")
}
func (l *Linux) inspect(ctx context.Context, token string, r Resource, complete bool) error {
	switch r.Kind {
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
			if x.MTU != s.MTU || !slices.Contains(x.Flags, "UP") {
				return errors.New("interface configuration changed")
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
	}](ctx, l, "-4", "-j", "address", "show", "dev", s.Name)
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
	if e := l.inspect(ctx, token, r, false); e != nil {
		return e
	}
	switch r.Kind {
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
		case "type", "dst", "dev", "table", "protocol", "scope", "metric", "flags":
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
		case "priority", "src", "srclen", "dst", "dstlen", "table", "protocol", "flags", "uid_start", "uid_end":
		default:
			v.Unknown = true
		}
	}
	return nil
}
