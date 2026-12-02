//go:build linux

package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"stunturn/internal/model"
	"time"
)

type nftObject = map[string]any

func guardTable(s GuardSpec) string {
	h := sha256.Sum256([]byte(s.Interface))
	return "omnilink_g_" + hex.EncodeToString(h[:12])
}
func (l *Linux) EnableKernelGuard() error {
	p, e := exec.LookPath("nft")
	if e != nil {
		return e
	}
	l.nft = p
	return nil
}
func (l *Linux) nftRun(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	if l.nft == "" {
		return nil, errors.New("kernel guard disabled")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.nft, args...)
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Stdin = bytes.NewReader(input)
	var out, stderr limitedOutput
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if e := cmd.Run(); e != nil {
		return nil, fmt.Errorf("nft: %w (%s)", e, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}
func nftMatch(left, right any, op string) any {
	return nftObject{"match": nftObject{"op": op, "left": left, "right": right}}
}
func nftMeta(key string) any { return nftObject{"meta": nftObject{"key": key}} }
func nftPayload(protocol, field string) any {
	return nftObject{"payload": nftObject{"protocol": protocol, "field": field}}
}
func nftSet(values []any) any {
	if len(values) == 1 {
		return values[0]
	}
	return nftObject{"set": values}
}
func nftPrefixes(prefixes []string, ipv6 bool) []any {
	var out []any
	for _, v := range prefixes {
		p, _ := netip.ParsePrefix(v)
		if p.Addr().Is6() != ipv6 {
			continue
		}
		if p.Bits() == p.Addr().BitLen() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, nftObject{"prefix": nftObject{"addr": p.Addr().String(), "len": p.Bits()}})
		}
	}
	return out
}

// Generate both input and expected kernel structure. No raw expressions, device
// names or commands arrive from protocol modules. Unknown kernel objects fail
// verification; comments alone never constitute proof of ownership.
func guardObjects(s GuardSpec, token string, serviceUID ...int) []nftObject {
	if s.Frame != nil {
		return frameGateObjects(s, token)
	}
	table := guardTable(s)
	objects := []nftObject{{"table": nftObject{"family": "inet", "name": table, "comment": tag(token)}}}
	for _, c := range []struct {
		name, hook string
		prio       int
	}{{"outbound", "postrouting", -10}, {"inbound", "prerouting", -150}} {
		objects = append(objects, nftObject{"chain": nftObject{"family": "inet", "table": table, "name": c.name, "type": "filter", "hook": c.hook, "prio": c.prio, "policy": "accept"}})
	}
	// New Mesh policies also check the actual destination after prerouting
	// DNAT. The pre-DNAT check alone cannot constrain a redirected LAN target.
	// An explicit flag preserves the exact object shape of older journals.
	directions := []string{"outbound", "inbound"}
	if s.PostDNAT {
		for _, hook := range []string{"input", "forward"} {
			name := "final_" + hook
			objects = append(objects, nftObject{"chain": nftObject{"family": "inet", "table": table, "name": name, "type": "filter", "hook": hook, "prio": -5, "policy": "accept"}})
			directions = append(directions, name)
		}
	}
	if s.Forwarding != nil && !*s.Forwarding {
		objects = append(objects, nftObject{"chain": nftObject{"family": "inet", "table": table, "name": "local_only", "type": "filter", "hook": "forward", "prio": -5, "policy": "accept"}})
		for _, side := range []string{"iifname", "oifname"} {
			objects = append(objects, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": "local_only", "expr": []any{nftMatch(nftMeta(side), s.Interface, "=="), nftObject{"drop": nil}}}})
		}
	}
	objects = append(objects, nftObject{"set": nftObject{"family": "inet", "table": table, "name": "live", "type": "ifname", "size": 1, "flags": []string{"timeout"}}})
	rule := func(chain string, expr []any) {
		objects = append(objects, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": chain, "expr": expr}})
	}
	if s.Capture != nil {
		uid := 0
		if len(serviceUID) > 0 {
			uid = serviceUID[0]
		}
		objects = append(objects, captureObjects(s, table, uid)...)
	}
	for _, direction := range directions {
		iface := "oifname"
		if direction != "outbound" {
			iface = "iifname"
		}
		rule(direction, []any{nftMatch(nftMeta(iface), s.Interface, "!="), nftObject{"return": nil}})
		for _, scope := range GuardPolicies(s) {
			reply := direction != "outbound"
			if scope.Direction == "provider" {
				reply = !reply
			}
			for _, ipv6 := range []bool{false, true} {
				src, dst := nftPrefixes(scope.Sources, ipv6), nftPrefixes(scope.Destinations, ipv6)
				if len(src) == 0 || len(dst) == 0 {
					continue
				}
				ip := "ip"
				if ipv6 {
					ip = "ip6"
				}
				if reply {
					src, dst = dst, src
				}
				if reply && scope.ErrorFeedback {
					for _, expr := range feedbackRules(scope, iface, ipv6) {
						rule(direction, expr)
					}
				}
				for _, protocol := range scope.Networks {
					expr := []any{nftMatch(nftMeta(iface), "@live", "==")}
					if reply {
						expr = append(expr, nftMatch(nftObject{"ct": nftObject{"key": "state"}}, "established", "in"), nftMatch(nftObject{"ct": nftObject{"key": "direction"}}, "reply", "=="))
					}
					if scope.PublicOnly {
						field := "daddr"
						if reply {
							field = "saddr"
						}
						if ipv6 {
							expr = append(expr, nftMatch(nftPayload(ip, field), nftObject{"prefix": nftObject{"addr": "2000::", "len": 3}}, "=="))
						}
						var blocked []string
						for _, p := range model.PublicAddressExclusions() {
							if p.Addr().Is6() == ipv6 {
								blocked = append(blocked, p.String())
							}
						}
						if len(blocked) > 0 {
							expr = append(expr, nftMatch(nftPayload(ip, field), nftSet(nftPrefixes(blocked, ipv6)), "!="))
						}
					}
					expr = append(expr, nftMatch(nftPayload(ip, "saddr"), nftSet(src), "=="), nftMatch(nftPayload(ip, "daddr"), nftSet(dst), "=="))
					if protocol == "icmp" {
						proto, typ := "icmp", "echo-request"
						if ipv6 {
							proto = "icmpv6"
						}
						if reply {
							typ = "echo-reply"
						}
						expr = append(expr, nftMatch(nftPayload(proto, "type"), typ, "=="), nftMatch(nftPayload(proto, "code"), 0, "=="))
					} else {
						port := "dport"
						if reply {
							port = "sport"
						}
						if len(scope.Ports) == 0 {
							expr = append(expr, nftMatch(nftPayload(protocol, port), 0, "!="))
						} else {
							ps := make([]any, len(scope.Ports))
							for i, p := range scope.Ports {
								ps[i] = p
							}
							expr = append(expr, nftMatch(nftPayload(protocol, port), nftSet(ps), "=="))
						}
					}
					expr = append(expr, nftObject{"accept": nil})
					rule(direction, expr)
				}
			}
		}
		rule(direction, []any{nftObject{"drop": nil}})
	}

	return objects
}
func (l *Linux) createGuard(ctx context.Context, token string, r Resource) error {
	s, e := spec[GuardSpec](r)
	if e != nil {
		return e
	}
	return l.createNFTObjects(ctx, guardObjects(s, token, l.uid))
}
func (l *Linux) createNFTObjects(ctx context.Context, objects []nftObject) error {
	commands := []nftObject{}
	for i, o := range objects {
		action := "add"
		if i == 0 {
			action = "create"
		}
		commands = append(commands, nftObject{action: o})
	}
	input, _ := json.Marshal(nftObject{"nftables": commands})
	_, e := l.nftRun(ctx, input, "-j", "-f", "-")
	return e
}

// Canonicalize only known volatile fields and unordered sets. All additional
// rules, flags, expressions and objects are compared, including rule order.
func canonicalNFT(data []byte, iface any) (map[string][]string, error) {
	var doc struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if e := json.Unmarshal(data, &doc); e != nil {
		return nil, e
	}
	result := map[string][]string{}
	for _, o := range doc.Objects {
		if len(o) != 1 {
			return nil, errors.New("invalid nft object")
		}
		for kind, raw := range o {
			if kind == "metainfo" {
				continue
			}
			if kind != "table" && kind != "chain" && kind != "set" && kind != "rule" {
				return nil, errors.New("foreign nft object")
			}
			var v map[string]any
			if e := json.Unmarshal(raw, &v); e != nil {
				return nil, e
			}
			delete(v, "handle")
			if kind == "set" {
				if elem, ok := v["elem"]; ok {
					// Only the single bounded interface lease is mutable. Never ignore an
					// unexpected element or a persistent (non-expiring) permission.
					list, ok := elem.([]any)
					if !ok || len(list) > 1 {
						return nil, errors.New("foreign guard lease")
					}
					for _, item := range list {
						m, ok := item.(map[string]any)
						if !ok || len(m) != 1 {
							return nil, errors.New("invalid guard lease")
						}
						v, ok := m["elem"].(map[string]any)
						if !ok || len(v) != 3 || v["val"] != iface {
							return nil, errors.New("invalid guard lease element")
						}
						timeout, tok := v["timeout"].(float64)
						expires, eok := v["expires"].(float64)
						if !tok || !eok || timeout <= 0 || timeout > MaxGuardLease.Seconds() || expires < 0 || expires > timeout {
							return nil, errors.New("invalid guard lease lifetime")
						}
					}
					delete(v, "elem")
				}
			}
			key := kind
			if kind == "rule" {
				key += ":" + fmt.Sprint(v["chain"])
			}
			normalized := normalizeNFT(v)
			b, _ := json.Marshal(normalized)
			result[key] = append(result[key], string(b))
		}
	}
	for kind, list := range result {
		if !strings.HasPrefix(kind, "rule:") {
			sort.Strings(list)
		}
	}
	return result, nil
}
func normalizeNFT(v any) any {
	switch x := v.(type) {
	case map[string]any:
		// nft versions serialize associative label unions either as a binary
		// tree or a flat list. Normalize only numeric OR operands, preserving
		// every bit and rejecting all other structural differences as before.
		if len(x) == 1 {
			if _, ok := x["|"]; ok {
				var values []float64
				var flatten func(any) bool
				flatten = func(v any) bool {
					if n, ok := v.(float64); ok {
						values = append(values, n)
						return true
					}
					m, ok := v.(map[string]any)
					if !ok || len(m) != 1 {
						return false
					}
					items, ok := m["|"].([]any)
					if !ok || len(items) < 2 {
						return false
					}
					for _, item := range items {
						if !flatten(item) {
							return false
						}
					}
					return true
				}
				if flatten(x) {
					sort.Float64s(values)
					return map[string]any{"|": values}
				}
			}
		}
		// nft 1.0.x prints code 0 symbolically even for Echo. Normalize only
		// these exact protocol/field/value equivalents, never unknown expressions.
		if match, ok := x["match"].(map[string]any); ok {
			if left, ok := match["left"].(map[string]any); ok {
				if ct, ok := left["ct"].(map[string]any); ok && ct["key"] == "label" {
					if right, ok := match["right"].(map[string]any); ok && len(right) == 1 {
						if operands, ok := right["&"].([]any); ok && len(operands) == 2 && operands[0] == float64(0) && operands[1] == float64(1) {
							// nft serializes the empty label bitset as -1; label 0
							// by itself means bit zero, not an empty bitset.
							match["right"] = float64(-1)
						}
					}
				}
				if payload, ok := left["payload"].(map[string]any); ok && payload["field"] == "code" {
					if payload["protocol"] == "icmp" && match["right"] == "net-unreachable" || payload["protocol"] == "icmpv6" && match["right"] == "no-route" {
						match["right"] = float64(0)
					}
				}
			}
		}
		for k, value := range x {
			x[k] = normalizeNFT(value)
		}
		if set, ok := x["set"].([]any); ok {
			sort.Slice(set, func(i, j int) bool {
				a, _ := json.Marshal(set[i])
				b, _ := json.Marshal(set[j])
				return string(a) < string(b)
			})
		}
	case []any:
		for i := range x {
			x[i] = normalizeNFT(x[i])
		}
	}
	return v
}
func (l *Linux) guardExists(ctx context.Context, s GuardSpec) (bool, error) {
	return l.nftTableExists(ctx, guardTable(s), guardFamily(s))
}
func (l *Linux) nftTableExists(ctx context.Context, table string, families ...string) (bool, error) {
	family := "inet"
	if len(families) > 0 {
		family = families[0]
	}
	data, e := l.nftRun(ctx, nil, "-j", "list", "tables")
	if e != nil {
		return false, e
	}
	var doc struct {
		Objects []struct {
			Table struct{ Family, Name string } `json:"table"`
		} `json:"nftables"`
	}
	if e = json.Unmarshal(data, &doc); e != nil {
		return false, e
	}
	for _, o := range doc.Objects {
		if o.Table.Family == family && o.Table.Name == table {
			return true, nil
		}
	}
	return false, nil
}
func (l *Linux) inspectGuard(ctx context.Context, token string, r Resource, complete bool) error {
	s, e := spec[GuardSpec](r)
	if e != nil {
		return e
	}
	return l.inspectNFTObjects(ctx, guardTable(s), s.Interface, guardObjects(s, token, l.uid), complete)
}
func (l *Linux) inspectNFTObjects(ctx context.Context, table string, iface any, objects []nftObject, complete bool) error {
	family := "inet"
	if len(objects) > 0 {
		if tab, ok := objects[0]["table"].(nftObject); ok && tab["family"] == "netdev" {
			family = "netdev"
		}
	}
	exists, e := l.nftTableExists(ctx, table, family)
	if e != nil {
		return e
	}
	if !exists {
		if complete {
			return errors.New("owned nft table missing")
		}
		return nil
	}
	data, e := l.nftRun(ctx, nil, "-j", "list", "table", family, table)
	if e != nil {
		return e
	}
	if family == "netdev" {
		data, e = verifyFrameChainDevices(ctx, data, table, iface)
		if e != nil {
			return e
		}
	}
	actual, e := canonicalNFT(data, iface)
	if e != nil {
		return e
	}
	expectedData, _ := json.Marshal(nftObject{"nftables": objects})
	expected, e := canonicalNFT(expectedData, iface)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("owned nft table contains external changes")
	}
	return nil
}

func (l *Linux) RenewGuard(ctx context.Context, _ Owner, token string, r Resource, until time.Time) error {
	if r.Kind == DNS {
		return l.renewDNS(ctx, token, r, until)
	}
	if e := l.inspectGuard(ctx, token, r, true); e != nil {
		return e
	}
	s, _ := spec[GuardSpec](r)
	command := "flush set " + guardFamily(s) + " " + guardTable(s) + " live\n"
	// Subtract the entire maximum netlink command duration. A delayed command
	// may expire early but cannot grant beyond the caller's absolute deadline.
	seconds := min(int(time.Until(until).Seconds()), int(MaxGuardLease.Seconds())) - 3
	if !until.IsZero() && seconds > 0 {
		command += "add element " + guardFamily(s) + " " + guardTable(s) + " live { " + strconv.Quote(s.Interface) + " timeout " + strconv.Itoa(seconds) + "s }\n"
	}
	_, e := l.nftRun(ctx, []byte(command), "-f", "-")
	return e
}

func (l *Linux) Quiesce(ctx context.Context, _ Owner, token string, attempted []Resource) error {
	for _, r := range attempted {
		if r.Kind == DNS {
			if err := l.inspectDNS(ctx, token, r, false); err != nil {
				return err
			}
			exists, err := l.nftTableExists(ctx, dnsTable)
			if err != nil {
				return err
			}
			if exists {
				if err = l.renewDNS(ctx, token, r, time.Time{}); err != nil {
					return err
				}
			}
			continue
		}
		if r.Kind != Firewall {
			continue
		}
		if err := l.inspectGuard(ctx, token, r, false); err != nil {
			return err
		}
		s, err := spec[GuardSpec](r)
		if err != nil {
			return err
		}
		exists, err := l.guardExists(ctx, s)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if _, err := l.nftRun(ctx, []byte("flush set "+guardFamily(s)+" "+guardTable(s)+" live\n"), "-f", "-"); err != nil {
			return err
		}
	}
	return nil
}
func (l *Linux) removeGuard(ctx context.Context, token string, r Resource) error {
	if e := l.inspectGuard(ctx, token, r, false); e != nil {
		return e
	}
	s, _ := spec[GuardSpec](r)
	exists, e := l.guardExists(ctx, s)
	if e != nil || !exists {
		return e
	}
	_, e = l.nftRun(ctx, []byte("delete table "+guardFamily(s)+" "+guardTable(s)+"\n"), "-f", "-")
	return e
}

func guardReason(path string) string {
	if path == "" {
		return "disabled"
	}
	return "owned TUN only; expiring ACL"
}
