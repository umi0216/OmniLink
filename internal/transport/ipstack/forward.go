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
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"stunturn/internal/transport/packet"
	"stunturn/internal/transport/stream"
)

// Packet exits terminate IPv4/IPv6 TCP/UDP in userspace; they require no host NAT or
// forwarding firewall rules. ICMP and fragmented packets are deliberately rejected.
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
	f, ok := packet.ParseFlow(request)
	if !ok || f.Protocol != 17 {
		return nil
	}
	h := f.HeaderLength
	if h == 40 && h+8+len(payload) > packet.IPv6MTU {
		return nil
	}
	b := make([]byte, h+8+len(payload))
	if h == 20 {
		b[0], b[8], b[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		copy(b[12:16], request[16:20])
		copy(b[16:20], request[12:16])
		binary.BigEndian.PutUint16(b[10:12], internetChecksum(b[:20]))
	} else {
		b[0], b[6], b[7] = 0x60, 17, 64
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		copy(b[8:24], request[24:40])
		copy(b[24:40], request[8:24])
	}
	copy(b[h:h+2], request[h+2:h+4])
	copy(b[h+2:h+4], request[h:h+2])
	binary.BigEndian.PutUint16(b[h+4:h+6], uint16(8+len(payload)))
	copy(b[h+8:], payload)
	sum := packet.TransportChecksum(b, h)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(b[h+6:h+8], sum)
	return b
}

// Forward implements the negotiated TCP/UDP userspace executor. Check and Dial are supplied by
// the owning access/egress boundary; it neither owns policy nor host routes.
func Forward(parent context.Context, c packet.Endpoint, sourceCheck func(netip.Addr) error, check func(string, string) error, dial func(context.Context, string, string) (net.Conn, error)) {
	if sourceCheck == nil || check == nil || dial == nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	ep := channel.New(256, packet.IPv6MTU, "")
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	defer s.Close()
	defer ep.Close()
	if s.CreateNIC(1, ep) != nil {
		return
	}
	_ = s.SetPromiscuousMode(1, true)
	_ = s.SetSpoofing(1, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	var output sync.Mutex
	send := func(b []byte) error {
		f, ok := packet.ParseFlow(b)
		if !ok || sourceCheck(f.Destination) != nil {
			return errors.New("invalid output packet")
		}
		proto := "tcp"
		if f.Protocol == 17 {
			proto = "udp"
		}
		target := net.JoinHostPort(f.Source.String(), strconv.Itoa(int(f.SourcePort)))
		if err := check(proto, target); err != nil {
			return err
		}
		output.Lock()
		defer output.Unlock()
		return c.WritePacket(b)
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
		b, err := c.ReadPacket()
		if err != nil {
			return
		}
		flow, ok := packet.ParseFlow(b)
		source, dest, protocol := flow.Source, flow.Destination, flow.Protocol
		if !ok || sourceCheck(source) != nil || (protocol != 6 && protocol != 17) || len(b) < 28 {
			continue
		}
		network := "tcp"
		if protocol == 17 {
			network = "udp"
		}
		target := net.JoinHostPort(dest.String(), strconv.Itoa(int(flow.DestinationPort)))
		if check(network, target) != nil {
			continue
		}
		if protocol == 6 {
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
			proto := ipv4.ProtocolNumber
			if source.Is6() {
				proto = ipv6.ProtocolNumber
			}
			ep.InjectInbound(proto, p)
			p.DecRef()
			continue
		}
		key := netip.AddrPortFrom(source, flow.SourcePort).String() + "|" + netip.AddrPortFrom(dest, flow.DestinationPort).String()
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
			session = &udpSession{out, append([]byte{}, b...)}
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
					reply := udpReply(v.template, data[:n])
					if reply == nil {
						continue
					}
					if send(reply) != nil {
						cancel()
						return
					}
				}
			}(key, session)
		}
		_ = session.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, _ = session.conn.Write(b[flow.HeaderLength+8:])
	}
}
