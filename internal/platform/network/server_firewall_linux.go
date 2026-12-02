//go:build linux

package network

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
)

const serverFirewallTable = "omnilink_system"

type linuxServerFirewall struct{ linux *Linux }

func newLinuxServerFirewall() (*linuxServerFirewall, error) {
	p, e := exec.LookPath("nft")
	if e != nil {
		return nil, e
	}
	return &linuxServerFirewall{linux: &Linux{nft: p}}, nil
}
func serverFirewallObjects(v ServerFirewallVersion) []nftObject {
	if !v.Policy.Enabled {
		return nil
	}
	p := v.Policy
	objects := []nftObject{{"table": nftObject{"family": "inet", "name": serverFirewallTable, "comment": tag(v.Token)}}}
	rule := func(chain, id string, expr ...any) {
		r := nftObject{"family": "inet", "table": serverFirewallTable, "chain": chain, "expr": expr}
		if id != "" {
			r["comment"] = id
		}
		objects = append(objects, nftObject{"rule": r})
	}
	for _, chain := range []struct{ name, policy string }{{"input", p.Input}, {"output", p.Output}, {"forward", p.Forward}} {
		name := chain.name
		objects = append(objects, nftObject{"chain": nftObject{"family": "inet", "table": serverFirewallTable, "name": name, "type": "filter", "hook": name, "prio": 20, "policy": chain.policy}})
		if name != "forward" {
			iface := "iifname"
			if name == "output" {
				iface = "oifname"
			}
			rule(name, "loopback", nftMatch(nftMeta(iface), "lo", "=="), nftObject{"accept": nil})
			rule(name, "ipv6-neighbors", nftMatch(nftPayload("ip6", "hoplimit"), 255, "=="), nftMatch(nftPayload("icmpv6", "type"), nftSet([]any{"nd-router-solicit", "nd-router-advert", "nd-neighbor-solicit", "nd-neighbor-advert"}), "=="), nftObject{"accept": nil})
			rule(name, "ipv6-errors", nftMatch(nftPayload("icmpv6", "type"), nftSet([]any{"destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem"}), "=="), nftObject{"accept": nil})
		}
		rule(name, "invalid", nftMatch(nftObject{"ct": nftObject{"key": "state"}}, "invalid", "=="), nftObject{"drop": nil})
		for _, r := range p.Rules {
			if !r.Enabled || r.Direction != name {
				continue
			}
			families := []string{r.Family}
			if r.Family == "any" && r.Protocol == "icmp" {
				families = []string{"ipv4", "ipv6"}
			}
			for _, family := range families {
				expr := []any{}
				if r.InInterface != "" {
					expr = append(expr, nftMatch(nftMeta("iifname"), r.InInterface, "=="))
				}
				if r.OutInterface != "" {
					expr = append(expr, nftMatch(nftMeta("oifname"), r.OutInterface, "=="))
				}
				if family != "any" && !hostFilterPrefix(r.Source) && !hostFilterPrefix(r.Destination) && r.Protocol != "icmp" {
					expr = append(expr, nftMatch(nftMeta("nfproto"), family, "=="))
				}
				payload := "ip"
				if family == "ipv6" {
					payload = "ip6"
				}
				for _, field := range []struct{ key, text string }{{"saddr", r.Source}, {"daddr", r.Destination}} {
					if hostFilterPrefix(field.text) {
						expr = append(expr, nftMatch(nftPayload(payload, field.key), nftPrefixes([]string{field.text}, family == "ipv6")[0], "=="))
					}
				}
				if r.Protocol != "any" && len(r.Ports) == 0 {
					proto := r.Protocol
					if proto == "icmp" && family == "ipv6" {
						proto = "ipv6-icmp"
					}
					expr = append(expr, nftMatch(nftMeta("l4proto"), proto, "=="))
				}
				if len(r.Ports) > 0 {
					ports := []any{}
					for _, text := range r.Ports {
						lo, hi, _ := serverPort(text)
						if lo == hi {
							ports = append(ports, lo)
						} else {
							ports = append(ports, nftObject{"range": []any{lo, hi}})
						}
					}
					expr = append(expr, nftMatch(nftPayload(r.Protocol, "dport"), nftSet(ports), "=="))
				}
				if r.Action == "reject" {
					expr = append(expr, nftObject{"reject": nftObject{"type": "icmpx", "expr": "admin-prohibited"}})
				} else {
					expr = append(expr, nftObject{r.Action: nil})
				}
				rule(name, r.ID, expr...)
			}
		}
		// Explicit denials precede connection tracking, so revoking a source also
		// blocks its already-established flow. Return traffic otherwise survives.
		rule(name, "established", nftMatch(nftObject{"ct": nftObject{"key": "state"}}, nftSet([]any{"established", "related"}), "=="), nftObject{"accept": nil})
	}
	return objects
}
func (d *linuxServerFirewall) Verify(ctx context.Context, v ServerFirewallVersion) error {
	if !v.Policy.Enabled {
		exists, e := d.linux.nftTableExists(ctx, serverFirewallTable)
		if e != nil {
			return e
		}
		if exists {
			return errors.New("本机防火墙表与已保存配置不一致；保留现场")
		}
		return nil
	}
	return d.linux.inspectNFTObjects(ctx, serverFirewallTable, nil, serverFirewallObjects(v), true)
}
func serverFirewallBatch(from, to ServerFirewallVersion) []byte {
	commands := []nftObject{}
	if from.Policy.Enabled {
		commands = append(commands, nftObject{"delete": nftObject{"table": nftObject{"family": "inet", "name": serverFirewallTable}}})
	}
	for _, o := range serverFirewallObjects(to) {
		action := "add"
		if _, ok := o["table"]; ok {
			action = "create"
		}
		commands = append(commands, nftObject{action: o})
	}
	b, _ := json.Marshal(nftObject{"nftables": commands})
	return b
}
func (d *linuxServerFirewall) Check(ctx context.Context, from, to ServerFirewallVersion) error {
	if e := d.Verify(ctx, from); e != nil {
		return e
	}
	if !from.Policy.Enabled && !to.Policy.Enabled {
		return nil
	}
	_, e := d.linux.nftRun(ctx, serverFirewallBatch(from, to), "-c", "-j", "-f", "-")
	return e
}
func (d *linuxServerFirewall) Replace(ctx context.Context, from, to ServerFirewallVersion) error {
	if e := d.Verify(ctx, from); e != nil {
		return e
	}
	if !from.Policy.Enabled && !to.Policy.Enabled {
		return nil
	}
	_, e := d.linux.nftRun(ctx, serverFirewallBatch(from, to), "-j", "-f", "-")
	return e
}
func (d *linuxServerFirewall) Restore(ctx context.Context, desired, attempted ServerFirewallVersion) error {
	if d.Verify(ctx, desired) == nil {
		return nil
	}
	exists, e := d.linux.nftTableExists(ctx, serverFirewallTable)
	if e != nil {
		return e
	}
	if !exists {
		empty := ServerFirewallVersion{Policy: defaultServerFirewall()}
		return d.Replace(ctx, empty, desired)
	}
	// Only an exact journalled trial may be replaced by its previous policy.
	if e = d.Verify(ctx, attempted); e != nil {
		return e
	}
	return d.Replace(ctx, attempted, desired)
}
