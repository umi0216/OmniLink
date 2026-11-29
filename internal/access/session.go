// Package access owns local traffic acquisition. It does not authorize remote
// targets, select network paths, or mutate host interfaces and routes.
package access

import (
	"context"
	"errors"
	"net"
	"strconv"

	"stunturn/internal/model"
	"stunturn/internal/transport/ipstack"
	"stunturn/internal/transport/stream"
)

type Session struct {
	Spec        model.AccessSpec
	DialFlow    func(context.Context, string, string) (net.Conn, error)
	DialPackets func(context.Context) (net.Conn, error)
	Check       func(string, string) error
}

func (s *Session) Listen() (net.Listener, error) {
	host, port, err := net.SplitHostPort(s.Spec.Listen)
	ip := net.ParseIP(host)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || ip == nil || !ip.IsLoopback() || n < 1024 || n > 65535 || s.Spec.NetworkPlan != "" {
		return nil, errors.New("invalid local access listener")
	}
	if s.Spec.Mode != "proxy" && s.Spec.Mode != "packet-listener" {
		return nil, errors.New("unsupported access mode")
	}
	return net.Listen("tcp", s.Spec.Listen)
}
func (s *Session) Handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	switch s.Spec.Mode {
	case "proxy":
		if s.DialFlow == nil || (s.Spec.Protocol != "http" && s.Spec.Protocol != "socks5") {
			return
		}
		ServeProxy(ctx, c, s.Spec.Protocol, func(ctx context.Context, address string) (net.Conn, error) { return s.DialFlow(ctx, "tcp", address) })
	case "packet-listener":
		if s.Spec.Protocol != "ipv4" {
			return
		}
		if s.DialPackets != nil {
			out, err := s.DialPackets(ctx)
			if err != nil {
				return
			}
			defer out.Close()
			stream.Bridge(ctx, c, out)
		} else if s.DialFlow != nil && s.Check != nil {
			ipstack.Forward(ctx, c, s.Check, s.DialFlow)
		}
	}
}
