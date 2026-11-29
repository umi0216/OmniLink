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
	h, p, err := net.SplitHostPort(address)
	if err != nil {
		return "", "", errors.New("目标需要主机和端口")
	}
	h, err = normalizeExitHost(h)
	if err != nil {
		return "", "", err
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return "", "", errors.New("无效端口")
	}
	allowed := false
	for _, v := range s.Ports {
		if int(v) == port {
			allowed = true
		}
	}
	if !allowed {
		return "", "", errors.New("端口未授权")
	}
	for _, pattern := range s.Hosts {
		if pattern == "*" {
			return h, strconv.Itoa(port), nil
		}
		wildcard := strings.HasPrefix(pattern, "*.")
		base, _ := normalizeExitHost(strings.TrimPrefix(pattern, "*."))
		if !wildcard && h == base || wildcard && strings.HasSuffix(h, "."+base) {
			return h, strconv.Itoa(port), nil
		}
	}
	return "", "", errors.New("目标未授权")
}

var exitBlockedPrefixes = func() []netip.Prefix {
	raw := []string{"0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001::/32", "2002::/16", "3fff::/20"}
	out := []netip.Prefix{}
	for _, p := range raw {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func publicExitIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range exitBlockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type exitResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type exitDialer func(context.Context, string, string) (net.Conn, error)

func dialExitTarget(ctx context.Context, s model.Service, address string, resolver exitResolver, dial exitDialer) (net.Conn, error) {
	h, p, err := exitTarget(s, address)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(h); e == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = resolver.LookupNetIP(ctx, "ip", h)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("目标没有可用地址")
	}
	for _, ip := range ips {
		if !publicExitIP(ip) {
			return nil, errors.New("出口不允许私有、回环、链路本地或保留地址")
		}
	}
	// Dial a validated numeric address, never resolve the name a second time.
	for _, ip := range ips {
		c, e := dial(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), p))
		if e == nil {
			return c, nil
		}
		err = e
	}
	return nil, err
}
func Serve(ctx context.Context, c net.Conn, service model.Service) {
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
	if service.ID == "" {
		_, _ = c.Write([]byte{2})
		return
	}
	dial, done := context.WithTimeout(ctx, 8*time.Second)
	out, err := dialExitTarget(dial, service, string(b), net.DefaultResolver, (&net.Dialer{}).DialContext)
	done()
	if err != nil {
		_, _ = c.Write([]byte{1})
		return
	}
	defer out.Close()
	if _, err = c.Write([]byte{0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	stream.Bridge(ctx, c, out)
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
