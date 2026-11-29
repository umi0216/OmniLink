package packet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// EgressGuard tracks replies independently of address transformation. It never
// rewrites a packet; the policy callback is supplied by the trusted application.
type packetFlow struct {
	local, target         [4]byte
	localPort, remotePort uint16
	protocol              byte
}
type flowLease struct {
	until                time.Time
	established          bool
	finOut, finIn, reset bool
}
type EgressGuard struct {
	check func(source netip.Addr, network, target string) error
	mu    sync.Mutex
	flows map[packetFlow]flowLease
	now   func() time.Time
}

func NewEgressGuard(check func(netip.Addr, string, string) error) *EgressGuard {
	return &EgressGuard{check: check, flows: map[packetFlow]flowLease{}, now: time.Now}
}
func checksum4(b []byte) uint16 {
	var sum uint32
	for len(b) > 1 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}
func transportChecksum(b []byte) uint16 {
	pseudo := make([]byte, 12+len(b)-20)
	copy(pseudo, b[12:20])
	pseudo[9] = b[9]
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(b)-20))
	copy(pseudo[12:], b[20:])
	return checksum4(pseudo)
}
func (m *EgressGuard) Allow(b []byte, outbound bool) bool {
	source, target, protocol, ok := IPv4Flow(b)
	if !ok || m == nil || m.check == nil {
		return false
	}
	port := binary.BigEndian.Uint16(b[22:24])
	if !outbound {
		source, target = target, source
		port = binary.BigEndian.Uint16(b[20:22])
	}
	network := "tcp"
	if protocol == 17 {
		network = "udp"
	}
	if m.check(source, network, net.JoinHostPort(target.String(), strconv.Itoa(int(port)))) != nil {
		return false
	}
	return m.allowFlow(b, outbound)
}

// IPv4Flow validates the supported executor semantics before source/target
// checks. IPv6, fragments, options and non-TCP/UDP traffic remain unsupported.
func IPv4Flow(b []byte) (netip.Addr, netip.Addr, byte, bool) {
	bad := func() (netip.Addr, netip.Addr, byte, bool) { return netip.Addr{}, netip.Addr{}, 0, false }
	if len(b) < 28 || b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || binary.BigEndian.Uint16(b[6:8])&0xbfff != 0 || checksum4(b[:20]) != 0 {
		return bad()
	}
	zeroUDP := false
	switch b[9] {
	case 6:
		if len(b) < 40 || int(b[32]>>4)*4 < 20 || 20+int(b[32]>>4)*4 > len(b) {
			return bad()
		}
	case 17:
		if int(binary.BigEndian.Uint16(b[24:26])) != len(b)-20 {
			return bad()
		}
		zeroUDP = binary.BigEndian.Uint16(b[26:28]) == 0
	default:
		return bad()
	}
	if !zeroUDP && transportChecksum(b) != 0 {
		return bad()
	}
	if binary.BigEndian.Uint16(b[20:22]) == 0 || binary.BigEndian.Uint16(b[22:24]) == 0 {
		return bad()
	}
	return netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[9], true
}

// A network exit is outbound access, not permission for the provider to initiate
// connections to services listening on this host. Accept only matching replies.
func (m *EgressGuard) allowFlow(b []byte, outbound bool) bool {
	key := packetFlow{local: [4]byte(b[12:16]), target: [4]byte(b[16:20]), localPort: binary.BigEndian.Uint16(b[20:22]), remotePort: binary.BigEndian.Uint16(b[22:24]), protocol: b[9]}
	if !outbound {
		key.local, key.target = [4]byte(b[16:20]), [4]byte(b[12:16])
		key.localPort, key.remotePort = key.remotePort, key.localPort
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	lease, exists := m.flows[key]
	if exists && outbound && b[9] == 6 && b[33]&0x12 == 0x02 {
		lease = flowLease{}
	}
	if exists && !now.Before(lease.until) {
		delete(m.flows, key)
		exists = false
	}
	if !exists {
		if !outbound || key.localPort == 0 || key.remotePort == 0 || b[9] == 6 && b[33]&0x12 != 0x02 {
			return false
		}
		if len(m.flows) >= 1024 {
			for key, v := range m.flows {
				if !now.Before(v.until) {
					delete(m.flows, key)
				}
			}
			if len(m.flows) >= 1024 {
				return false
			}
		}
	}
	idle := 2 * time.Minute
	if b[9] == 6 {
		flags := b[33]
		if !outbound && flags&0x12 == 0x02 {
			return false
		}
		if !outbound && flags&0x12 == 0x12 {
			lease.established = true
		}
		idle = 30 * time.Second
		if lease.established {
			idle = 2 * time.Hour
		}
		if flags&0x04 != 0 {
			lease.reset = true
		}
		if flags&0x01 != 0 {
			if outbound {
				lease.finOut = true
			} else {
				lease.finIn = true
			}
		}
		if lease.reset || lease.finOut && lease.finIn {
			idle = 30 * time.Second
		}
	}
	lease.until = now.Add(idle)
	m.flows[key] = lease
	return true
}
