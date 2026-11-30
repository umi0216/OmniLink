//go:build linux

package network

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/ti-mo/conntrack"
)

const dnsTable = "omnilink_dns_local"

func dnsLabel(token string) []byte {
	h := sha256.Sum256([]byte("omnilink-dns-label-v1\x00" + token))
	return h[:16]
}
func dnsObjects(s DNSSpec, token string, serviceUID int) []nftObject {
	objects := []nftObject{{"table": nftObject{"family": "inet", "name": dnsTable, "comment": tag(token)}}}
	objects = append(objects, nftObject{"set": nftObject{"family": "inet", "table": dnsTable, "name": "live", "type": "inet_service", "size": 1, "flags": []string{"timeout"}}})
	rule := func(chain string, expr ...any) {
		objects = append(objects, nftObject{"rule": nftObject{"family": "inet", "table": dnsTable, "chain": chain, "expr": expr}})
	}
	ct := func(key string) any { return nftObject{"ct": nftObject{"key": key}} }
	originalPort := nftObject{"ct": nftObject{"key": "proto-dst", "dir": "original"}}
	label := labelExpression(dnsLabel(token))
	for _, c := range []struct {
		name, kind string
		priority   int
	}{{"before", "filter", -110}, {"translate", "nat", -100}, {"after", "filter", 301}} {
		objects = append(objects, nftObject{"chain": nftObject{"family": "inet", "table": dnsTable, "name": c.name, "type": c.kind, "hook": "output", "prio": c.priority, "policy": "accept"}})
		rule(c.name, nftMatch(nftMeta("skuid"), serviceUID, "=="), nftObject{"return": nil})
		if s.UID != nil {
			rule(c.name, nftMatch(nftMeta("skuid"), *s.UID, "!="), nftObject{"return": nil})
		}
		// Reply packets from unrelated local DNS servers are not captured.
		rule(c.name, nftMatch(ct("direction"), "reply", "=="), nftObject{"return": nil})
		for _, proto := range []string{"tcp", "udp"} {
			switch c.name {
			case "before":
				rule(c.name, nftMatch(nftPayload(proto, "dport"), 53, "=="), nftMatch(nftPayload(proto, "dport"), "@live", "!="), nftObject{"drop": nil})
			case "translate":
				rule(c.name, nftMatch(nftPayload(proto, "dport"), "@live", "=="), nftMatch(ct("label"), labelExpression(make([]byte, 16)), "=="), nftObject{"mangle": nftObject{"key": ct("label"), "value": label}}, nftObject{"redirect": nftObject{"port": s.Port}})
			case "after":
				// Conntrack original tuple also catches a pre-existing non-DNAT
				// connection. It is blocked rather than allowed to bypass capture.
				base := []any{nftMatch(originalPort, 53, "==")}
				for _, ip := range []struct{ protocol, address string }{{"ip", "127.0.0.1"}, {"ip6", "::1"}} {
					expr := append([]any{}, base...)
					expr = append(expr, nftMatch(originalPort, "@live", "=="), nftMatch(ct("label"), label, "=="), nftMatch(ct("status"), "dnat", "in"), nftMatch(nftMeta("oifname"), "lo", "=="), nftMatch(nftPayload(ip.protocol, "daddr"), ip.address, "=="), nftMatch(nftPayload(proto, "dport"), s.Port, "=="), nftObject{"return": nil})
					rule(c.name, expr...)
				}
				rule(c.name, nftMatch(nftMeta("l4proto"), proto, "=="), nftMatch(originalPort, 53, "=="), nftObject{"drop": nil})
				// Untracked/fragmented packets cannot evade the original tuple check.
				rule(c.name, nftMatch(nftPayload(proto, "dport"), 53, "=="), nftObject{"drop": nil})
			}
		}
	}
	return objects
}

func (l *Linux) checkDNSListeners(ctx context.Context, s DNSSpec) error {
	for _, item := range []struct{ path, address, state string }{{"tcp", "127.0.0.1", "0A"}, {"tcp6", "::1", "0A"}, {"udp", "127.0.0.1", "07"}, {"udp6", "::1", "07"}} {
		f, err := os.Open("/proc/net/" + item.path)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
		f.Close()
		if err != nil {
			return err
		}
		sockets, err := parseCaptureSockets(b)
		if err != nil {
			return err
		}
		found := false
		for _, socket := range sockets {
			if socket.local.Port() != s.Port || socket.state != item.state {
				continue
			}
			ip := socket.local.Addr()
			if ip.IsUnspecified() {
				return errors.New("DNS port has a wildcard listener")
			}
			if ip == netip.MustParseAddr(item.address) {
				if uint64(socket.uid) != uint64(l.uid) {
					return errors.New("DNS listener belongs to another account")
				}
				found = true
			}
		}
		if !found {
			return errors.New("both TCP/UDP loopback DNS families must be listening")
		}
	}
	return ctx.Err()
}
func (l *Linux) inspectDNS(ctx context.Context, token string, r Resource, complete bool) error {
	s, err := spec[DNSSpec](r)
	if err != nil {
		return err
	}
	return l.inspectNFTObjects(ctx, dnsTable, float64(53), dnsObjects(s, token, l.uid), complete)
}
func (l *Linux) renewDNS(ctx context.Context, token string, r Resource, until time.Time) error {
	if err := l.inspectDNS(ctx, token, r, true); err != nil {
		return err
	}
	command := "flush set inet " + dnsTable + " live\n"
	seconds := min(int(time.Until(until).Seconds()), int(MaxGuardLease.Seconds())) - 3
	if !until.IsZero() && seconds > 0 {
		command += "add element inet " + dnsTable + " live { 53 timeout " + strconv.Itoa(seconds) + "s }\n"
	}
	_, err := l.nftRun(ctx, []byte(command), "-f", "-")
	return err
}
func dnsFlowOwned(f conntrack.Flow, s DNSSpec) bool {
	proto := f.TupleOrig.Proto
	if proto.Protocol != 6 && proto.Protocol != 17 || proto.DestinationPort != 53 || f.TupleReply.Proto.Protocol != proto.Protocol || f.TupleReply.Proto.SourcePort != s.Port {
		return false
	}
	ip := f.TupleReply.IP.SourceAddress
	return (ip == netip.MustParseAddr("127.0.0.1") || ip == netip.IPv6Loopback()) && f.Status.DstNAT() && f.Status.DstNATDone()
}
func (l *Linux) removeDNS(ctx context.Context, token string, r Resource) error {
	if err := l.inspectDNS(ctx, token, r, false); err != nil {
		return err
	}
	s, err := spec[DNSSpec](r)
	if err != nil {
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
	if err = deleteOwnedConntrack(ctx, dnsLabel(token), func(f conntrack.Flow) bool { return dnsFlowOwned(f, s) }); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	_, err = l.nftRun(ctx, []byte("delete table inet "+dnsTable+"\n"), "-f", "-")
	return err
}
func (l *Linux) restoreDNSSafety(ctx context.Context, token string, r Request) error {
	if err := l.Validate(r); err != nil {
		return err
	}
	res := r.Resources[0]
	exists, err := l.nftTableExists(ctx, dnsTable)
	if err != nil {
		return err
	}
	if exists {
		return l.inspectDNS(ctx, token, res, true)
	}
	s, err := spec[DNSSpec](res)
	if err != nil {
		return err
	}
	return l.createNFTObjects(ctx, dnsObjects(s, token, l.uid))
}
