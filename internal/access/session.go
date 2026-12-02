// Package access owns local traffic acquisition. It does not authorize remote
// targets, select network paths, or mutate host interfaces and routes.
package access

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"golang.org/x/net/dns/dnsmessage"

	"stunturn/internal/model"
	"stunturn/internal/transport/datagram"
	"stunturn/internal/transport/ipstack"
	"stunturn/internal/transport/packet"
)

type Session struct {
	DialDatagram func(context.Context) (net.Conn, error)
	ObserveDNS   func(context.Context, dnsmessage.Question, *dnsmessage.Message) error
	Spec         model.AccessSpec
	DialFlow     func(context.Context, string, string) (net.Conn, error)
	DialPackets  func(context.Context) (packet.Endpoint, error)
	CheckSource  func(netip.Addr) error
	Check        func(string, string) error
}

func (s *Session) Listen() (net.Listener, error) {
	if err := s.validateListener(); err != nil {
		return nil, err
	}
	if s.Spec.Mode == "dns" {
		return listenDNSStreams(s.Spec.Listen)
	}
	if s.Spec.Mode == "port" && s.Spec.Protocol == "udp" {
		return datagram.Listen(s.Spec.Listen)
	}
	return net.Listen("tcp", s.Spec.Listen)
}
func (s *Session) validateListener() error {
	host, port, err := net.SplitHostPort(s.Spec.Listen)
	ip := net.ParseIP(host)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || ip == nil || !ip.IsLoopback() || n < 1024 || n > 65535 || s.Spec.NetworkPlan != "" {
		return errors.New("invalid local access listener")
	}
	if !(s.Spec.Mode == "port" && s.Spec.Protocol == "udp") && s.Spec.Mode != "proxy" && s.Spec.Mode != "packet-listener" && s.Spec.Mode != "dns" {
		return errors.New("unsupported access mode")
	}
	if s.Spec.Mode == "dns" {
		return model.ValidateDNSAccess(s.Spec.Protocol, s.Spec.DNS)
	}
	return nil
}
func (s *Session) ListenDNSPacket() (*DNSPackets, error) {
	if s.Spec.Mode != "dns" {
		return nil, errors.New("DNS UDP listener requires DNS access")
	}
	if err := s.validateListener(); err != nil {
		return nil, err
	}
	return listenDNSPackets(s.Spec.Listen)
}
func (s *Session) dnsClient() *DNSClient {
	return &DNSClient{Protocol: s.Spec.Protocol, Config: *s.Spec.DNS, Dial: s.DialFlow, Observe: s.ObserveDNS}
}
func (s *Session) ServeDNSUDP(ctx context.Context, c *DNSPackets) error {
	if s.Spec.Mode != "dns" || s.Spec.DNS == nil {
		return errors.New("DNS access unavailable")
	}
	return c.serve(ctx, s.dnsClient())
}
func (s *Session) Handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	switch s.Spec.Mode {
	case "port":
		if s.Spec.Protocol != "udp" || s.DialDatagram == nil {
			return
		}
		out, e := s.DialDatagram(ctx)
		if e != nil {
			return
		}
		defer out.Close()
		datagram.Bridge(ctx, c, out)
	case "dns":
		if s.Spec.DNS == nil {
			return
		}
		s.dnsClient().HandleTCP(ctx, c)
	case "proxy":
		if s.Spec.Protocol == "socks5-udp" && s.DialFlow != nil {
			ServeDatagramProxy(ctx, c, func(ctx context.Context, address string) (net.Conn, error) { return s.DialFlow(ctx, "udp", address) })
			return
		}
		if s.DialFlow == nil || (s.Spec.Protocol != "http" && s.Spec.Protocol != "socks5") {
			return
		}
		ServeProxy(ctx, c, s.Spec.Protocol, func(ctx context.Context, address string) (net.Conn, error) { return s.DialFlow(ctx, "tcp", address) })
	case "packet-listener":
		if (s.Spec.Protocol != "ipv4" && s.Spec.Protocol != "ip") || s.CheckSource == nil || s.Check == nil {
			return
		}
		if s.DialPackets != nil {
			out, err := s.DialPackets(ctx)
			if err != nil {
				return
			}
			defer out.Close()
			packet.BridgeEgress(ctx, packet.NewStream(c), out, packet.NewEgressGuard(func(source netip.Addr, network, target string) error {
				if err := s.CheckSource(source); err != nil {
					return err
				}
				return s.Check(network, target)
			}))
		} else if s.DialFlow != nil && s.Check != nil {
			ipstack.Forward(ctx, packet.NewStream(c), s.CheckSource, s.Check, s.DialFlow)
		}
	}
}
