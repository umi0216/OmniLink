package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/transport/datagram"
	"stunturn/internal/transport/stream"
)

func Validate(s model.Service) error {
	if s.Name == "" || len(s.Name) > 100 || len(s.ID) > 64 || s.Target != "" || len(s.Hosts) == 0 || len(s.Hosts) > 64 || len(s.Ports) == 0 || len(s.Ports) > 64 {
		return errors.New("出口需要名称、允许的目标和端口；不能填写固定后端")
	}
	for _, h := range s.Hosts {
		if h == "*" {
			continue
		}
		h = strings.TrimPrefix(h, "*.")
		if _, err := normalizeExitHost(h); err != nil {
			return err
		}
	}
	for _, p := range s.Ports {
		if p == 0 {
			return errors.New("出口端口必须为 1–65535")
		}
	}
	return nil
}
func normalizeExitHost(h string) (string, error) {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if ip, err := netip.ParseAddr(h); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), nil
	}
	if len(h) == 0 || len(h) > 253 {
		return "", errors.New("无效目标主机")
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("无效目标主机")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("域名需使用 ASCII / punycode")
			}
		}
	}
	return h, nil
}
func exitTarget(s model.Service, address string) (string, string, error) {
	if err := StaticPolicy(s).Check("tcp", address, netip.Addr{}); err != nil {
		return "", "", err
	}
	h, p, _ := net.SplitHostPort(address)
	h, _ = normalizeExitHost(h)
	port, _ := strconv.Atoi(p)
	return h, strconv.Itoa(port), nil
}

func publicExitIP(ip netip.Addr) bool { return model.PublicAddress(ip) }

type exitResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type exitDialer func(context.Context, string, string) (net.Conn, error)

func dialExitTarget(ctx context.Context, s model.Service, address string, resolver exitResolver, dial exitDialer) (net.Conn, error) {
	return StaticPolicy(s).Dial(ctx, "tcp", address, resolver, dial)
}
func Serve(ctx context.Context, c net.Conn, service model.Service) {
	ServeStream(ctx, c, StaticPolicy(service))
}
func ServeStream(ctx context.Context, c net.Conn, policy *Enforcer) {
	ServeStreamDial(ctx, c, policy, (&net.Dialer{}).DialContext)
}

func ServeStreamDial(ctx context.Context, c net.Conn, policy *Enforcer, dial func(context.Context, string, string) (net.Conn, error)) {
	serveTarget(ctx, c, policy, dial, "tcp")
}

// ServeDatagramDial requires a separately negotiated UDP execution plan.
func ServeDatagramDial(ctx context.Context, c net.Conn, policy *Enforcer, dial func(context.Context, string, string) (net.Conn, error)) {
	serveTarget(ctx, c, policy, dial, "udp")
}
func serveTarget(ctx context.Context, c net.Conn, policy *Enforcer, dial func(context.Context, string, string) (net.Conn, error), network string) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n == 0 || n > 512 {
		return
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	if policy == nil {
		_, _ = c.Write([]byte{2})
		return
	}
	out, err := policy.Dial(ctx, network, string(b), net.DefaultResolver, dial)
	if err != nil {
		_, _ = c.Write([]byte{1})
		return
	}
	defer out.Close()
	if _, err = c.Write([]byte{0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	if network == "udp" {
		datagram.Bridge(ctx, datagram.OverStream(c), out)
	} else {
		stream.Bridge(ctx, c, out)
	}
}

func Request(ctx context.Context, c net.Conn, address string) (net.Conn, error) {
	success := false
	defer func() {
		if !success {
			_ = c.Close()
		}
	}()
	if len(address) == 0 || len(address) > 512 {
		return nil, errors.New("invalid exit address")
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	frame := make([]byte, 2+len(address))
	binary.BigEndian.PutUint16(frame, uint16(len(address)))
	copy(frame[2:], address)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	var response [1]byte
	if _, err := io.ReadFull(c, response[:]); err != nil {
		return nil, err
	}
	if response[0] != 0 {
		return nil, errors.New("出口拒绝目标或目标无法连接")
	}
	_ = c.SetDeadline(time.Time{})
	success = true
	return c, nil
}

// PublicPrefix is the conservative CIDR compiler for kernel policies. It uses
// the same exclusions as individual target access and rejects mixed ranges.
func PublicPrefix(p netip.Prefix) bool { return model.PublicPrefix(p) }
