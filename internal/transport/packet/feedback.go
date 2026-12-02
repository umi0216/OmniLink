package packet

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

// Error feedback never grants router addresses implicitly. The sender must be
// the authorized destination of a recently sent TCP/UDP packet. Transit-router
// errors require a separate authorization model and are deliberately rejected.
func parseNativeError(b []byte, outer Flow) (NativeFlow, bool) {
	body := b[outer.HeaderLength:]
	if len(body) < 8 {
		return NativeFlow{}, false
	}
	typ, code := body[0], body[1]
	valid := false
	if outer.Protocol == 1 {
		valid = (typ == 3 && code <= 15 || typ == 11 && code <= 1 || typ == 12 && code <= 2) && internetChecksum(body) == 0
	} else {
		valid = (typ == 1 && code <= 6 || typ == 2 && code == 0 || typ == 3 && code <= 1 || typ == 4 && code <= 2) && TransportChecksum(b, 40) == 0
	}
	if !valid {
		return NativeFlow{}, false
	}
	quoted, ok := quotedFlow(body[8:])
	if !ok || outer.Source != quoted.Destination || outer.Destination != quoted.Source {
		return NativeFlow{}, false
	}
	return NativeFlow{Flow: outer, Network: "icmp", Error: true, Quoted: quoted}, true
}

// ICMP quotes may contain only the original IP header and eight transport
// bytes. Validate that bounded subset; never treat it as a complete IP packet.
func quotedFlow(b []byte) (Flow, bool) {
	var f Flow
	if len(b) < 28 {
		return f, false
	}
	total := 0
	switch b[0] >> 4 {
	case 4:
		if b[0] != 0x45 || binary.BigEndian.Uint16(b[6:8])&0xbfff != 0 || internetChecksum(b[:20]) != 0 {
			return f, false
		}
		f.HeaderLength, f.Protocol = 20, b[9]
		f.Source, f.Destination = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		total = int(binary.BigEndian.Uint16(b[2:4]))
	case 6:
		if len(b) < 48 {
			return f, false
		}
		f.HeaderLength, f.Protocol = 40, b[6]
		f.Source, f.Destination = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		if f.Source.Is4In6() || f.Destination.Is4In6() {
			return f, false
		}
		total = 40 + int(binary.BigEndian.Uint16(b[4:6]))
	default:
		return f, false
	}
	if f.Protocol != 6 && f.Protocol != 17 || total > IPv6MTU || total < len(b) || total < f.HeaderLength+8 || f.Protocol == 6 && total < f.HeaderLength+20 {
		return f, false
	}
	t := b[f.HeaderLength:]
	if f.Protocol == 17 && (int(binary.BigEndian.Uint16(t[4:6])) != total-f.HeaderLength || f.HeaderLength == 40 && binary.BigEndian.Uint16(t[6:8]) == 0) {
		return f, false
	}
	f.SourcePort, f.DestinationPort = binary.BigEndian.Uint16(t[:2]), binary.BigEndian.Uint16(t[2:4])
	return f, f.SourcePort != 0 && f.DestinationPort != 0
}

type feedbackHistory struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
	ring    [1024][32]byte
	next    int
	now     func() time.Time
}

func newFeedbackHistory() *feedbackHistory {
	return &feedbackHistory{entries: make(map[[32]byte]time.Time), now: time.Now}
}

// Bind the quote to the recently observed header and first eight L4 bytes
// (including TCP sequence or UDP length/checksum). Hop limit and IP checksum
// change in transit and are excluded. Payloads are not retained.
func feedbackKey(b []byte, f Flow) [32]byte {
	var canonical [48]byte
	copy(canonical[:], b[:f.HeaderLength+8])
	if f.HeaderLength == 20 {
		canonical[1], canonical[8], canonical[10], canonical[11] = 0, 0, 0, 0
	} else {
		canonical[0], canonical[1], canonical[2], canonical[3], canonical[7] = 0x60, 0, 0, 0, 0
	}
	return sha256.Sum256(canonical[:])
}

func (h *feedbackHistory) record(b []byte, f Flow) {
	k := feedbackKey(b, f)
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.entries[k]; !exists {
		delete(h.entries, h.ring[h.next])
		h.ring[h.next] = k
		h.next = (h.next + 1) % len(h.ring)
	}
	h.entries[k] = h.now().Add(30 * time.Second)
}

func (g *NativeGuard) allowFeedback(b []byte, f NativeFlow) bool {
	network := "tcp"
	if f.Quoted.Protocol == 17 {
		network = "udp"
	}
	// The original target port and protocol must still be authorized. ICMP
	// feedback does not confer general ICMP initiation permission.
	if g.check(NativeFlow{Flow: f.Quoted, Network: network}) != nil {
		return false
	}
	reverse := f.Quoted
	reverse.Source, reverse.Destination = reverse.Destination, reverse.Source
	reverse.SourcePort, reverse.DestinationPort = reverse.DestinationPort, reverse.SourcePort
	if !g.flows.inspectFlow(reverse, false, false) {
		return false
	}
	k := feedbackKey(b[f.HeaderLength+8:], f.Quoted)
	g.feedback.mu.Lock()
	defer g.feedback.mu.Unlock()
	return g.feedback.now().Before(g.feedback.entries[k])
}
