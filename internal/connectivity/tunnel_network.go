package connectivity

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// tunnelNetwork owns only the isolated WireGuard userspace stack, never host
// interfaces or routes. Read consumes gVisor's synchronized endpoint queue
// directly: no notification callback can send to a separately closed channel.
type tunnelNetwork struct {
	stack  *stack.Stack
	ep     *channel.Endpoint
	events chan tun.Event
	mtu    int
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.RWMutex // endpoint creation/injection versus stack destruction
	once   sync.Once
}

func newTunnelNetwork(ip netip.Addr, mtu int) (*tunnelNetwork, error) {
	ctx, cancel := context.WithCancel(context.Background())
	n := &tunnelNetwork{ctx: ctx, cancel: cancel, mtu: mtu, events: make(chan tun.Event, 1), ep: channel.New(1024, uint32(mtu), "")}
	n.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	fail := func(err tcpip.Error) (*tunnelNetwork, error) {
		n.Close()
		return nil, fmt.Errorf("tunnel stack: %s", err)
	}
	sack := tcpip.TCPSACKEnabled(true)
	if err := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fail(err)
	}
	if err := n.stack.CreateNIC(1, n.ep); err != nil {
		return fail(err)
	}
	proto, subnet := ipv4.ProtocolNumber, header.IPv4EmptySubnet
	if ip.Is6() {
		proto, subnet = ipv6.ProtocolNumber, header.IPv6EmptySubnet
	}
	if err := n.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix()}, stack.AddressProperties{}); err != nil {
		return fail(err)
	}
	n.stack.AddRoute(tcpip.Route{Destination: subnet, NIC: 1})
	n.events <- tun.EventUp
	return n, nil
}
func (n *tunnelNetwork) Name() (string, error)    { return "omnilink-userspace", nil }
func (n *tunnelNetwork) File() *os.File           { return nil }
func (n *tunnelNetwork) Events() <-chan tun.Event { return n.events }
func (n *tunnelNetwork) MTU() (int, error)        { return n.mtu, nil }
func (n *tunnelNetwork) BatchSize() int           { return 1 }
func (n *tunnelNetwork) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p := n.ep.ReadContext(n.ctx)
	if p == nil {
		return 0, os.ErrClosed
	}
	defer p.DecRef()
	v := p.ToView()
	defer v.Release()
	if len(bufs) == 0 || len(sizes) == 0 || offset < 0 || offset > len(bufs[0]) || v.Size() > len(bufs[0])-offset {
		return 0, io.ErrShortBuffer
	}
	sizes[0] = copy(bufs[0][offset:], v.AsSlice())
	return 1, nil
}
func (n *tunnelNetwork) Write(bufs [][]byte, offset int) (int, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.ctx.Err() != nil {
		return 0, os.ErrClosed
	}
	for i, b := range bufs {
		if offset < 0 || offset > len(b) {
			return i, io.ErrShortBuffer
		}
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch b[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			return i, syscall.EAFNOSUPPORT
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		n.ep.InjectInbound(proto, p)
		p.DecRef()
	}
	return len(bufs), nil
}
func (n *tunnelNetwork) Close() error {
	n.once.Do(func() {
		n.cancel() // unblock Read and in-flight dial before taking the lifecycle lock
		n.mu.Lock()
		defer n.mu.Unlock()
		n.ep.Close()
		n.stack.Destroy() // joins the transport workers before releasing the stack
		close(n.events)
	})
	return nil
}
func tunnelAddress(a netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv4.ProtocolNumber
	if a.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}, proto
}
func (n *tunnelNetwork) ListenTCPAddrPort(a netip.AddrPort) (*gonet.TCPListener, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.ctx.Err() != nil {
		return nil, os.ErrClosed
	}
	addr, proto := tunnelAddress(a)
	return gonet.ListenTCP(n.stack, addr, proto)
}
func (n *tunnelNetwork) DialContextTCPAddrPort(ctx context.Context, a netip.AddrPort) (*gonet.TCPConn, error) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	defer cancel()
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.ctx.Err() != nil {
		return nil, os.ErrClosed
	}
	addr, proto := tunnelAddress(a)
	return gonet.DialContextTCP(ctx, n.stack, addr, proto)
}
