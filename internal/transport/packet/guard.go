package packet

import (
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// EgressGuard tracks replies independently of address transformation. It never
// rewrites a packet; the policy callback is supplied by the trusted application.
type packetFlow struct {
	local, target         netip.Addr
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
func (m *EgressGuard) Allow(b []byte, outbound bool) bool {
	f, ok := ParseFlow(b)
	if !ok || m == nil || m.check == nil {
		return false
	}
	source, target, port := f.Source, f.Destination, f.DestinationPort
	if !outbound {
		source, target, port = target, source, f.SourcePort
	}
	network := "tcp"
	if f.Protocol == 17 {
		network = "udp"
	}
	if m.check(source, network, net.JoinHostPort(target.String(), strconv.Itoa(int(port)))) != nil {
		return false
	}
	return m.allowFlow(f, outbound)
}

// A network exit is outbound access, not permission for the provider to initiate
// connections to services listening on this host. Accept only matching replies.
func (m *EgressGuard) allowFlow(f Flow, outbound bool) bool {
	return m.inspectFlow(f, outbound, true)
}

func (m *EgressGuard) inspectFlow(f Flow, outbound, commit bool) bool {
	key := packetFlow{local: f.Source, target: f.Destination, localPort: f.SourcePort, remotePort: f.DestinationPort, protocol: f.Protocol}
	if !outbound {
		key.local, key.target = key.target, key.local
		key.localPort, key.remotePort = key.remotePort, key.localPort
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	lease, exists := m.flows[key]
	if exists && !now.Before(lease.until) {
		delete(m.flows, key)
		exists = false
	}
	// Inspect the stored deadline before resetting SYN state. Check is also used
	// after queueing: resetting first would expire (and delete) a live flow even
	// when this is a non-committing authorization check.
	if exists && outbound && f.Protocol == 6 && f.TCPFlags&0x12 == 0x02 {
		lease = flowLease{}
	}
	if !exists {
		if !outbound || key.localPort == 0 || key.remotePort == 0 || f.Protocol == 6 && f.TCPFlags&0x12 != 0x02 {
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
	if f.Protocol == 6 {
		flags := f.TCPFlags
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
	if commit {
		lease.until = now.Add(idle)
		m.flows[key] = lease
	}
	return true
}
