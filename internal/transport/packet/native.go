package packet

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

// NativeFlow is the explicitly supported IP routing subset. Packets retain
// their headers and payloads; this parser never creates transport connections.
type NativeFlow struct {
	Flow
	Network      string
	EchoReply    bool
	EchoSequence uint16
	Error        bool
	Quoted       Flow
}

func ParseNative(b []byte) (NativeFlow, bool) {
	if len(b) > IPv6MTU {
		return NativeFlow{}, false
	}
	if f, ok := ParseFlow(b); ok {
		n := "tcp"
		if f.Protocol == 17 {
			n = "udp"
		}
		return NativeFlow{Flow: f, Network: n}, true
	}
	var f Flow
	if len(b) < 28 {
		return NativeFlow{}, false
	}
	switch b[0] >> 4 {
	case 4:
		if b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || binary.BigEndian.Uint16(b[6:8])&0xbfff != 0 || internetChecksum(b[:20]) != 0 || b[9] != 1 {
			return NativeFlow{}, false
		}
		f = Flow{Source: netip.AddrFrom4([4]byte(b[12:16])), Destination: netip.AddrFrom4([4]byte(b[16:20])), HeaderLength: 20, Protocol: 1}
	case 6:
		if len(b) < 48 || b[6] != 58 || int(binary.BigEndian.Uint16(b[4:6])) != len(b)-40 {
			return NativeFlow{}, false
		}
		f = Flow{Source: netip.AddrFrom16([16]byte(b[8:24])), Destination: netip.AddrFrom16([16]byte(b[24:40])), HeaderLength: 40, Protocol: 58}
		if f.Source.Is4In6() || f.Destination.Is4In6() {
			return NativeFlow{}, false
		}
	default:
		return NativeFlow{}, false
	}
	body := b[f.HeaderLength:]
	if result, ok := parseNativeError(b, f); ok {
		return result, true
	}
	reply := false
	if body[1] != 0 {
		return NativeFlow{}, false
	}
	if f.Protocol == 1 {
		if body[0] != 8 && body[0] != 0 || internetChecksum(body) != 0 {
			return NativeFlow{}, false
		}
		reply = body[0] == 0
	} else {
		if body[0] != 128 && body[0] != 129 || TransportChecksum(b, 40) != 0 {
			return NativeFlow{}, false
		}
		reply = body[0] == 129
	}
	f.SourcePort = binary.BigEndian.Uint16(body[4:6])
	f.DestinationPort = f.SourcePort
	return NativeFlow{Flow: f, Network: "icmp", EchoReply: reply, EchoSequence: binary.BigEndian.Uint16(body[6:8])}, true
}

type echoKey struct {
	source, target netip.Addr
	id, sequence   uint16
}
type NativeGuard struct {
	check    func(NativeFlow) error
	flows    *EgressGuard
	mu       sync.Mutex
	echo     map[echoKey]time.Time
	feedback *feedbackHistory
}

func NewNativeGuard(check func(NativeFlow) error) *NativeGuard {
	return &NativeGuard{check: check, flows: NewEgressGuard(nil), echo: map[echoKey]time.Time{}}
}

// Feedback is enabled only by a capability negotiated by both peers. Legacy
// peers keep their echo-only semantics even when the local parser is upgraded.
func NewNativeGuardWithFeedback(check func(NativeFlow) error) *NativeGuard {
	g := NewNativeGuard(check)
	g.feedback = newFeedbackHistory()
	return g
}

// request means traffic initiated by the granted consumer. Replies are checked
// against current authorization as well as tracked flow state on every packet.
func (g *NativeGuard) Allow(b []byte, request bool) bool {
	return g.inspect(b, request, true)
}

// Check validates policy and reply affinity without opening or refreshing a flow.
// Queue admission must not authorize replies to packets that have not been sent.
func (g *NativeGuard) Check(b []byte, request bool) bool {
	return g.inspect(b, request, false)
}

func (g *NativeGuard) inspect(b []byte, request, commit bool) bool {
	f, ok := ParseNative(b)
	if !ok || g == nil || g.check == nil {
		return false
	}
	if f.Error {
		return !request && g.feedback != nil && g.allowFeedback(b, f)
	}
	policy := f
	if !request {
		policy.Source, policy.Destination = policy.Destination, policy.Source
		policy.SourcePort, policy.DestinationPort = policy.DestinationPort, policy.SourcePort
	}
	if g.check(policy) != nil {
		return false
	}
	if f.Network != "icmp" {
		allowed := g.flows.inspectFlow(f.Flow, request, commit)
		if allowed && request && commit && g.feedback != nil {
			g.feedback.record(b, f.Flow)
		}
		return allowed
	}
	if request == f.EchoReply {
		return false
	}
	key := echoKey{policy.Source, policy.Destination, policy.SourcePort, f.EchoSequence}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !request {
		return now.Before(g.echo[key])
	}
	if len(g.echo) >= 1024 {
		for k, t := range g.echo {
			if !now.Before(t) {
				delete(g.echo, k)
			}
		}
		if len(g.echo) >= 1024 {
			return false
		}
	}
	if commit {
		g.echo[key] = now.Add(30 * time.Second)
	}
	return true
}
