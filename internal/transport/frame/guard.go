package frame

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
	"sync"
	"time"
)

type owner struct {
	ips       model.SourceSet
	linkLocal netip.Addr
}

func (o owner) allows(a netip.Addr) bool { return o.ips.Allows(a) || a == o.linkLocal }

type Guard struct {
	families       []string
	source, target map[MAC]owner
	current        func() error
	ip             *packet.NativeGuard
	mu             sync.Mutex
	tokens         [2]float64
	updated        [2]time.Time
	rate           float64
}

// NewGuard consumes compiled authority, not client-advertised source ranges.
// current is evaluated for each frame, including ARP and Neighbor Discovery.
func NewGuard(source, target model.FrameSourcePolicy, policy model.FramePolicy, current func() error) (*Guard, error) {
	if current == nil || source.Domain.Validate() != nil || target.Domain.Validate() != nil || !source.Domain.Enabled || !target.Domain.Enabled || model.Digest(source.Domain) != model.Digest(target.Domain) || source.ExpiresAt.IsZero() || target.ExpiresAt.IsZero() || source.Domain.Ref != target.Domain.Ref || source.Domain.Ref != policy.Targets.Domain || source.Owner == target.Owner || policy.Validate() != nil {
		return nil, errors.New("frame authority mismatch")
	}
	// The publication's exact target ownership must match the compiled policy.
	if len(policy.Targets.Allocations) != len(target.Sources) {
		return nil, errors.New("frame targets mismatch")
	}
	for _, entry := range target.Sources {
		if !slices.Contains(policy.Targets.Allocations, entry.Allocation.Ref) {
			return nil, errors.New("frame target not authorized")
		}
	}
	authorityCurrent := current
	until := source.ExpiresAt
	if target.ExpiresAt.Before(until) {
		until = target.ExpiresAt
	}
	current = func() error {
		if !time.Now().Before(until) {
			return errors.New("frame authority expired")
		}
		return authorityCurrent()
	}
	compile := func(p model.FrameSourcePolicy) (map[MAC]owner, error) {
		out := map[MAC]owner{}
		for _, s := range p.Sources {
			mac, e := model.CanonicalMAC(s.Allocation.MAC)
			if e != nil {
				return nil, e
			}
			ips, e := model.ParseSourceSet(s.IPs.Prefixes)
			if e != nil {
				return nil, e
			}
			if _, exists := out[MAC(mac)]; exists {
				return nil, errors.New("duplicate MAC owner")
			}
			if s.LinkLocal != model.MACLinkLocal(mac).String() {
				return nil, errors.New("untrusted link local address")
			}
			for _, old := range out {
				if old.ips.Overlaps(ips) {
					return nil, errors.New("IP ownership overlaps between MACs")
				}
			}
			out[MAC(mac)] = owner{ips, model.MACLinkLocal(mac)}
		}
		if len(out) == 0 || len(out) > 32 {
			return nil, errors.New("bounded MAC ownership required")
		}
		return out, nil
	}
	a, e := compile(source)
	if e != nil {
		return nil, e
	}
	b, e := compile(target)
	if e != nil {
		return nil, e
	}
	for mac, x := range a {
		if _, ok := b[mac]; ok {
			return nil, errors.New("shared MAC across owners")
		}
		for _, y := range b {
			if x.ips.Overlaps(y.ips) {
				return nil, errors.New("shared IP across MAC owners")
			}
		}
	}
	networks := slices.Clone(policy.Networks)
	ports := policy.Ports
	ports.Values = slices.Clone(ports.Values)
	g := &Guard{families: slices.Clone(policy.Families), source: a, target: b, current: current, rate: float64(policy.BroadcastPPS)}
	g.ip = packet.NewNativeGuard(func(f packet.NativeFlow) error {
		if e := current(); e != nil {
			return e
		}
		if !slices.Contains(networks, f.Network) || f.Network != "icmp" && !ports.Allows(f.DestinationPort) {
			return errors.New("frame IP flow denied")
		}
		return nil
	})
	return g, nil
}
func (g *Guard) rateOK(request bool) bool {
	index := 0
	if !request {
		index = 1
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if g.updated[index].IsZero() {
		g.tokens[index] = g.rate
	} else {
		g.tokens[index] = min(g.rate, g.tokens[index]+now.Sub(g.updated[index]).Seconds()*g.rate)
	}
	g.updated[index] = now
	if g.tokens[index] < 1 {
		return false
	}
	g.tokens[index]--
	return true
}
func zeroPadding(b []byte, length int) ([]byte, bool) {
	if length < 0 || length > len(b) {
		return nil, false
	}
	if len(b) > length && (len(b)+14 > 60 || !bytes.Equal(b[length:], make([]byte, len(b)-length))) {
		return nil, false
	}
	return b[:length], true
}
func anyIP(owners map[MAC]owner, a netip.Addr) bool {
	for _, o := range owners {
		if o.allows(a) {
			return true
		}
	}
	return false
}

func (g *Guard) Allow(raw []byte, request bool) bool {
	if g == nil || g.current == nil {
		return false
	}
	if g.current() != nil {
		return false
	}
	f, ok := Parse(raw)
	if !ok {
		return false
	}
	if f.EtherType == 0x86dd && !slices.Contains(g.families, "ipv6") || f.EtherType != 0x86dd && !slices.Contains(g.families, "ipv4") {
		return false
	}
	from, to := g.source, g.target
	if !request {
		from, to = to, from
	}
	sender, ok := from[f.Source]
	if !ok {
		return false
	}
	switch f.EtherType {
	case 0x0806:
		return g.arp(f, sender, to, request)
	case 0x0800, 0x86dd:
		b := f.Payload
		length := 0
		if f.EtherType == 0x0800 {
			if len(b) < 20 || b[0] != 0x45 {
				return false
			}
			length = int(binary.BigEndian.Uint16(b[2:4]))
		} else {
			if len(b) < 40 || b[0]>>4 != 6 {
				return false
			}
			length = 40 + int(binary.BigEndian.Uint16(b[4:6]))
		}
		b, ok = zeroPadding(b, length)
		if !ok || len(b) > MTU {
			return false
		}
		if f.EtherType == 0x86dd && len(b) >= 48 && b[6] == 58 && (b[40] == 135 || b[40] == 136) {
			return g.neighbor(f, b, sender, to, request)
		}
		target, ok := to[f.Destination]
		if !ok {
			return false
		}
		flow, ok := packet.ParseNative(b)
		if !ok || !sender.allows(flow.Source) || !target.allows(flow.Destination) {
			return false
		}
		return g.ip.Allow(b, request)
	}
	return false
}
func (g *Guard) arp(f Ethernet, sender owner, to map[MAC]owner, request bool) bool {
	b, ok := zeroPadding(f.Payload, 28)
	if !ok {
		return false
	}
	if binary.BigEndian.Uint16(b[:2]) != 1 || binary.BigEndian.Uint16(b[2:4]) != 0x0800 || b[4] != 6 || b[5] != 4 || MAC(b[8:14]) != f.Source {
		return false
	}
	src, dst := netip.AddrFrom4([4]byte(b[14:18])), netip.AddrFrom4([4]byte(b[24:28]))
	if !sender.ips.Allows(src) || !anyIP(to, dst) {
		return false
	}
	op := binary.BigEndian.Uint16(b[6:8])
	if op == 1 {
		if f.Destination != Broadcast {
			target, ok := to[f.Destination]
			if !ok || !target.ips.Allows(dst) {
				return false
			}
		}
		if MAC(b[18:24]) != (MAC{}) && MAC(b[18:24]) != f.Destination {
			return false
		}
	} else if op == 2 {
		target, ok := to[f.Destination]
		if !ok || !target.ips.Allows(dst) || MAC(b[18:24]) != f.Destination {
			return false
		}
	} else {
		return false
	}
	return g.rateOK(request)
}
func solicitedNode(ip netip.Addr) (netip.Addr, MAC) {
	a := ip.As16()
	return netip.AddrFrom16([16]byte{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, a[13], a[14], a[15]}), MAC{0x33, 0x33, 0xff, a[13], a[14], a[15]}
}
func (g *Guard) neighbor(f Ethernet, b []byte, sender owner, to map[MAC]owner, request bool) bool {
	if len(b) < 64 || b[7] != 255 || b[41] != 0 || packet.TransportChecksum(b, 40) != 0 {
		return false
	}
	src, dst := netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
	target := netip.AddrFrom16([16]byte(b[48:64]))
	if target.IsMulticast() || target.IsUnspecified() || target.Is4In6() {
		return false
	}
	dad := src.IsUnspecified()
	op := b[40]
	if op == 135 {
		if binary.BigEndian.Uint32(b[44:48]) != 0 {
			return false
		}
		if dad {
			if !sender.allows(target) {
				return false
			}
		} else if !sender.allows(src) || !anyIP(to, target) {
			return false
		}
		group, mac := solicitedNode(target)
		if dst != group || f.Destination != mac {
			receiver, ok := to[f.Destination]
			if dad || !ok || !receiver.allows(dst) || dst != target {
				return false
			}
		}
	} else {
		// No router advertisements, unsolicited all-nodes updates or router flag.
		if dad || !sender.allows(src) || !sender.allows(target) || src != target || binary.BigEndian.Uint32(b[44:48])&0x9fffffff != 0 || binary.BigEndian.Uint32(b[44:48])&0x40000000 == 0 {
			return false
		}
		receiver, ok := to[f.Destination]
		if !ok || !receiver.allows(dst) {
			return false
		}
	}
	options := b[64:]
	seen := false
	for len(options) > 0 {
		if len(options) < 8 || options[1] != 1 || seen {
			return false
		}
		want := byte(1)
		if op == 136 {
			want = 2
		}
		if dad || options[0] != want || MAC(options[2:8]) != f.Source {
			return false
		}
		seen = true
		options = options[8:]
	}
	return g.rateOK(request)
}
