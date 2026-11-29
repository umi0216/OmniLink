package ipstack

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/stream"
)

// Packet exits terminate IPv4 TCP/UDP in userspace; they require no host NAT or
// forwarding firewall rules. ICMP and fragmented packets are deliberately rejected.
func ipv4Packet(b []byte) (netip.Addr, netip.Addr, int, bool) {
	if len(b) < 20 || b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 || internetChecksum(b[:20]) != 0 {
		return netip.Addr{}, netip.Addr{}, 0, false
	}
	return netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), int(b[9]), true
}
func internetChecksum(b []byte) uint16 {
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
func udpReply(request, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0] = 0x45
	b[8] = 64
	b[9] = 17
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	copy(b[12:16], request[16:20])
	copy(b[16:20], request[12:16])
	binary.BigEndian.PutUint16(b[10:12], internetChecksum(b[:20]))
	copy(b[20:22], request[22:24])
	copy(b[22:24], request[20:22])
	binary.BigEndian.PutUint16(b[24:26], uint16(8+len(payload)))
	copy(b[28:], payload)
	return b
}

// Forward retains the IPv4 packet executor. Check and Dial are supplied by
// the owning access/egress boundary; it neither owns policy nor host routes.
func Forward(parent context.Context, c net.Conn, check func(string, string) error, dial func(context.Context, string, string) (net.Conn, error)) {
	if check == nil || dial == nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	ep := channel.New(256, 1200, "")
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	defer s.Close()
	defer ep.Close()
	if s.CreateNIC(1, ep) != nil {
		return
	}
	_ = s.SetPromiscuousMode(1, true)
	_ = s.SetSpoofing(1, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	var output sync.Mutex
	send := func(b []byte) error {
		if len(b) < 24 {
			return errors.New("invalid output packet")
		}
		proto := "tcp"
		if b[9] == 17 {
			proto = "udp"
		} else if b[9] != 6 {
			return errors.New("unsupported output packet")
		}
		target := net.JoinHostPort(net.IP(b[12:16]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[20:22]))))
		if err := check(proto, target); err != nil {
			return err
		}
		output.Lock()
		defer output.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return packet.Write(c, b)
	}
	var wg sync.WaitGroup
	// All workers are stopped before their stack and link endpoint are destroyed.
	defer func() { cancel(); c.Close(); s.Close(); wg.Wait() }()
	slots := make(chan struct{}, 128)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 64, func(r *tcp.ForwarderRequest) {
		select {
		case slots <- struct{}{}:
		default:
			r.Complete(true)
			return
		}
		defer func() { <-slots }()
		id := r.ID()
		address := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		outbound, e := dial(ctx, "tcp", address)
		if e != nil {
			r.Complete(true)
			return
		}
		defer outbound.Close()
		q := new(waiter.Queue)
		endpoint, err := r.CreateEndpoint(q)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		incoming := gonet.NewTCPConn(q, endpoint)
		defer incoming.Close()
		stream.Bridge(ctx, incoming, outbound)
	}).HandlePacket)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			p := ep.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			b := append([]byte{}, v.AsSlice()...)
			v.Release()
			p.DecRef()
			if send(b) != nil {
				cancel()
				return
			}
		}
	}()
	type udpSession struct {
		conn     net.Conn
		template []byte
	}
	sessions := map[string]*udpSession{}
	var mu sync.Mutex
	defer func() {
		mu.Lock()
		for _, v := range sessions {
			v.conn.Close()
		}
		mu.Unlock()
	}()
	for ctx.Err() == nil {
		b, err := packet.Read(c)
		if err != nil {
			return
		}
		source, dest, protocol, ok := ipv4Packet(b)
		if !ok || source != netip.MustParseAddr("198.18.88.2") || (protocol != 6 && protocol != 17) || len(b) < 28 {
			continue
		}
		network := "tcp"
		if protocol == 17 {
			network = "udp"
		}
		target := net.JoinHostPort(dest.String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[22:24]))))
		if check(network, target) != nil {
			continue
		}
		if protocol == 6 {
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
			ep.InjectInbound(ipv4.ProtocolNumber, p)
			p.DecRef()
			continue
		}
		if int(binary.BigEndian.Uint16(b[24:26])) != len(b)-20 {
			continue
		}
		if binary.BigEndian.Uint16(b[26:28]) != 0 {
			pseudo := make([]byte, 12+len(b)-20)
			copy(pseudo, b[12:20])
			pseudo[9] = 17
			binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(b)-20))
			copy(pseudo[12:], b[20:])
			if internetChecksum(pseudo) != 0 {
				continue
			}
		}
		key := string(b[12:24])
		mu.Lock()
		session := sessions[key]
		capacity := len(sessions) < 64
		mu.Unlock()
		if session == nil {
			if !capacity {
				continue
			}
			out, e := dial(ctx, "udp", target)
			if e != nil {
				continue
			}
			session = &udpSession{out, append([]byte{}, b[:28]...)}
			mu.Lock()
			sessions[key] = session
			mu.Unlock()
			wg.Add(1)
			go func(key string, v *udpSession) {
				defer wg.Done()
				defer v.conn.Close()
				defer func() {
					mu.Lock()
					if sessions[key] == v {
						delete(sessions, key)
					}
					mu.Unlock()
				}()
				stop := context.AfterFunc(ctx, func() { v.conn.Close() })
				defer stop()
				data := make([]byte, 65507)
				for {
					_ = v.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
					n, err := v.conn.Read(data)
					if err != nil {
						return
					}
					if send(udpReply(v.template, data[:n])) != nil {
						cancel()
						return
					}
				}
			}(key, session)
		}
		_ = session.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, _ = session.conn.Write(b[28:])
	}
}
