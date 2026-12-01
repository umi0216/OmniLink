//go:build linux

package network

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func (l *Linux) EnableSiteRouting() error {
	if l.nft == "" {
		return errors.New("site routing requires kernel guard")
	}
	l.siteRouting = true
	return nil
}

func forwardingPath(s ForwardingSpec, field string) string {
	return "/proc/sys/net/" + s.Family + "/conf/" + s.Interface + "/" + field
}
func forwardingRead(s ForwardingSpec, field string) (int, error) {
	b, err := os.ReadFile(forwardingPath(s, field))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}
func forwardingWrite(s ForwardingSpec, field string, value int) error {
	return os.WriteFile(forwardingPath(s, field), []byte(strconv.Itoa(value)), 0600)
}

var errAttachmentGone = errors.New("physical attachment disappeared")

func forwardingIdentity(s ForwardingSpec) (*ForwardingBefore, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range interfaces {
		if i.Name == s.Interface {
			return &ForwardingBefore{Index: i.Index, MAC: i.HardwareAddr.String(), BootID: strings.TrimSpace(string(boot))}, nil
		}
	}
	return nil, errAttachmentGone
}
func sameForwardingDevice(a, b *ForwardingBefore) bool {
	return a != nil && b != nil && a.Index == b.Index && a.MAC == b.MAC && a.BootID == b.BootID
}
func forwardingImage(s ForwardingSpec) (*ForwardingBefore, error) {
	b, err := forwardingIdentity(s)
	if err != nil {
		return nil, err
	}
	if b.Forward, err = forwardingRead(s, "forwarding"); err != nil {
		return nil, err
	}
	if s.Family == "ipv6" {
		if b.AcceptRA, err = forwardingRead(s, "accept_ra"); err != nil {
			return nil, err
		}
		b.ForceForward, err = forwardingRead(s, "force_forwarding")
		if errors.Is(err, os.ErrNotExist) {
			b.ForceForward = -1
		} else if err != nil {
			return nil, err
		}
		b.GlobalForward, err = forwardingRead(ForwardingSpec{Interface: "all", Family: "ipv6"}, "forwarding")
		if err != nil {
			return nil, err
		}
	}
	return b, nil
}

func (l *Linux) Prepare(ctx context.Context, r Request) (Request, error) {
	if _, ok := hostResource(r); ok {
		return l.prepareHost(r)
	}
	for i, res := range r.Resources {
		if res.Kind == TUN {
			v, err := spec[InterfaceSpec](res)
			if err != nil {
				return r, err
			}
			if v.Forward {
				for _, address := range v.Addresses {
					if !strings.Contains(address, ":") {
						continue
					}
					_, err := os.Stat("/proc/sys/net/ipv6/conf/default/force_forwarding")
					if errors.Is(err, os.ErrNotExist) {
						global, e := forwardingRead(ForwardingSpec{Interface: "all", Family: "ipv6"}, "forwarding")
						if e != nil {
							return r, e
						}
						if global != 1 {
							return r, errors.New("IPv6 forwarding needs interface-level support or operator-enabled global forwarding")
						}
					} else if err != nil {
						return r, err
					}
				}
			}
		}
		if res.Kind == Firewall && r.Mesh {
			g, err := spec[GuardSpec](res)
			if err != nil {
				return r, err
			}
			for _, iface := range r.Resources {
				if iface.Kind != TUN {
					continue
				}
				v, err := spec[InterfaceSpec](iface)
				if err != nil {
					return r, err
				}
				if v.Name == g.Interface {
					if g.Forwarding != nil && *g.Forwarding != v.Forward {
						return r, errors.New("guard forwarding intent differs from interface")
					}
					forward := v.Forward
					g.Forwarding = &forward
					g.PostDNAT = true
					r.Resources[i].Spec, _ = json.Marshal(g)
				}
			}
		}
		if res.Kind != Forwarding {
			continue
		}
		s, err := spec[ForwardingSpec](res)
		if err != nil {
			return r, err
		}
		if s.Before != nil {
			return r, errors.New("forwarding restoration values are manager-owned")
		}
		if s.Before, err = forwardingImage(s); err != nil {
			return r, err
		}
		r.Resources[i].Spec, err = json.Marshal(s)
		if err != nil {
			return r, err
		}
	}
	return r, ctx.Err()
}

func forwardingTable(s ForwardingSpec) string {
	h := sha256.Sum256([]byte(s.Interface + ":" + s.Family))
	return "omnilink_f_" + hex.EncodeToString(h[:12])
}
func forwardingObjects(s ForwardingSpec, token string) []nftObject {
	table := forwardingTable(s)
	o := []nftObject{{"table": nftObject{"family": "inet", "name": table, "comment": tag(token)}}}
	if effectiveForwarding(s, s.Before) {
		return o
	}
	// Previously disabled forwarding must not enable unrelated LAN-to-WAN or
	// LAN-to-LAN routes. Existing user chains still apply to the permitted path.
	o = append(o, nftObject{"chain": nftObject{"family": "inet", "table": table, "name": "scope", "type": "filter", "hook": "forward", "prio": -5, "policy": "accept"}})
	o = append(o, nftObject{"rule": nftObject{"family": "inet", "table": table, "chain": "scope", "expr": []any{
		nftMatch(nftMeta("nfproto"), s.Family, "=="),
		nftMatch(nftMeta("iifname"), s.Interface, "=="),
		nftMatch(nftMeta("oifname"), s.Overlay, "!="),
		nftObject{"drop": nil},
	}}})
	return o
}
func (l *Linux) checkAttachmentRoutes(ctx context.Context, s ForwardingSpec) error {
	rows, err := l.routes(ctx)
	if err != nil {
		return err
	}
	for _, text := range s.Prefixes {
		want, _ := netip.ParsePrefix(text)
		covered := false
		for _, row := range rows {
			if row.Dev != s.Interface || row.Type != "" && row.Type != "unicast" || row.Table != nil && !number(row.Table, 254) && row.Table != "main" {
				continue
			}
			text := row.Dst
			if !strings.Contains(text, "/") {
				if a, err := netip.ParseAddr(text); err == nil {
					text = netip.PrefixFrom(a, a.BitLen()).String()
				}
			}
			p, err := netip.ParsePrefix(text)
			if err == nil && p.Bits() > 0 && p.Addr().BitLen() == want.Addr().BitLen() && p.Bits() <= want.Bits() && p.Contains(want.Addr()) {
				covered = true
			}
		}
		if !covered {
			return errors.New("published subnet lacks an explicit physical route on selected interface")
		}
	}
	return nil
}
func (l *Linux) checkForwarding(ctx context.Context, s ForwardingSpec) error {
	if s.Before == nil {
		return errors.New("physical forwarding requires a prepared plan")
	}
	current, err := forwardingImage(s)
	if err != nil {
		return err
	}
	if *current != *s.Before {
		return errors.New("physical interface changed after preview")
	}
	exists, err := l.nftTableExists(ctx, forwardingTable(s))
	if err != nil {
		return err
	}
	if exists {
		return errors.New("physical forwarding scope already owned")
	}
	if s.Family == "ipv6" && s.Before.ForceForward < 0 && s.Before.GlobalForward == 0 {
		return errors.New("IPv6 site routing needs per-interface force_forwarding support or operator-enabled global forwarding")
	}
	return l.checkAttachmentRoutes(ctx, s)
}
func effectiveForwarding(s ForwardingSpec, b *ForwardingBefore) bool {
	if s.Family == "ipv6" {
		return b.GlobalForward == 1 || b.ForceForward == 1
	}
	return b.Forward == 1
}
func desiredForwarding(s ForwardingSpec) ForwardingBefore {
	b := *s.Before
	if s.Family == "ipv4" {
		b.Forward = 1
	} else if b.ForceForward >= 0 {
		b.ForceForward = 1
	}
	return b
}

func (l *Linux) createForwarding(ctx context.Context, token string, r Resource) error {
	s, err := spec[ForwardingSpec](r)
	if err != nil {
		return err
	}
	if err = l.checkForwarding(ctx, s); err != nil {
		return err
	}
	if err = l.createNFTObjects(ctx, forwardingObjects(s, token)); err != nil {
		return err
	}
	// Gate is installed first. IPv6 force_forwarding leaves Host/Router and RA
	// settings intact. Never switch global forwarding on behalf of an attachment.
	if s.Family == "ipv4" && s.Before.Forward != 1 {
		return forwardingWrite(s, "forwarding", 1)
	}
	if s.Family == "ipv6" && s.Before.ForceForward == 0 {
		return forwardingWrite(s, "force_forwarding", 1)
	}
	return nil
}

func (l *Linux) inspectForwarding(ctx context.Context, token string, r Resource, complete bool) error {
	s, err := spec[ForwardingSpec](r)
	if err != nil {
		return err
	}
	if s.Before == nil {
		return errors.New("missing physical forwarding preimage")
	}
	identity, err := forwardingIdentity(s)
	if err != nil && !errors.Is(err, errAttachmentGone) {
		return err
	}
	if !sameForwardingDevice(identity, s.Before) {
		if complete {
			return errors.New("physical interface replaced or host rebooted; review attachment")
		}
		// Never restore an old sysctl value onto a different interface or boot.
		return l.inspectNFTObjects(ctx, forwardingTable(s), "", forwardingObjects(s, token), false)
	}
	current, err := forwardingImage(s)
	if err != nil {
		return err
	}
	desired := desiredForwarding(s)
	if complete && *current != desired {
		return errors.New("physical forwarding modified externally")
	}
	if !complete && (current.Forward != s.Before.Forward && current.Forward != desired.Forward || current.ForceForward != s.Before.ForceForward && current.ForceForward != desired.ForceForward) {
		return errors.New("physical forwarding recovery conflicts with external change")
	}
	if err = l.inspectNFTObjects(ctx, forwardingTable(s), "", forwardingObjects(s, token), complete); err != nil {
		return err
	}
	exists, err := l.nftTableExists(ctx, forwardingTable(s))
	if err != nil {
		return err
	}
	if !exists && (s.Family == "ipv4" && current.Forward != s.Before.Forward || s.Family == "ipv6" && current.ForceForward != s.Before.ForceForward) {
		return errors.New("forwarding scope missing; cannot prove ownership of changed settings")
	}
	return nil
}
func (l *Linux) removeForwarding(ctx context.Context, token string, r Resource) error {
	if err := l.inspectForwarding(ctx, token, r, false); err != nil {
		return err
	}
	s, _ := spec[ForwardingSpec](r)
	exists, err := l.nftTableExists(ctx, forwardingTable(s))
	if err != nil || !exists {
		return err
	}
	identity, err := forwardingIdentity(s)
	if err != nil && !errors.Is(err, errAttachmentGone) {
		return err
	}
	if sameForwardingDevice(identity, s.Before) {
		if s.Family == "ipv4" && s.Before.Forward != 1 {
			if err = forwardingWrite(s, "forwarding", s.Before.Forward); err != nil {
				return err
			}
		}
		if s.Family == "ipv6" && s.Before.ForceForward == 0 {
			if err = forwardingWrite(s, "force_forwarding", 0); err != nil {
				return err
			}
		}
	}

	_, err = l.nftRun(ctx, []byte("delete table inet "+forwardingTable(s)+"\n"), "-f", "-")
	return err
}
