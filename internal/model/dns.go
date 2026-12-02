package model

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

// DNSAccess is local traffic acquisition on an existing authorized exit. The
// server identity is TLS verification data, never authority to access that host.
type DNSAccess struct {
	Upstream   string           `json:"upstream"`
	ServerName string           `json:"server_name,omitempty"`
	Routes     []DomainSelector `json:"routes,omitempty"`
}

// AccessListenersOverlap accounts for DNS reserving both loopback families.
func AccessListenersOverlap(a, b AccessSpec) bool {
	if a.Listen == "" || b.Listen == "" {
		return false
	}
	udpA, udpB := a.Mode == "port" && a.Protocol == "udp", b.Mode == "port" && b.Protocol == "udp"
	if a.Mode != "dns" && b.Mode != "dns" && udpA != udpB {
		return false
	}
	if a.Listen == b.Listen {
		return true
	}
	ah, ap, ae := net.SplitHostPort(a.Listen)
	bh, bp, be := net.SplitHostPort(b.Listen)
	return ae == nil && be == nil && ap == bp && (a.Mode == "dns" || b.Mode == "dns") && (ah == "127.0.0.1" || ah == "::1") && (bh == "127.0.0.1" || bh == "::1")
}

func ValidateDNSAccess(protocol string, d *DNSAccess) error {
	if d == nil || protocol != "tcp" && protocol != "tls" {
		return errors.New("DNS requires explicit TCP or TLS upstream")
	}
	if len(d.Routes) > 0 {
		if err := ValidateDomainSelectors(d.Routes[0].Binding.Network, d.Routes); err != nil {
			return err
		}
	}
	a, err := netip.ParseAddrPort(d.Upstream)
	if err != nil || a.Port() == 0 || a.Addr().Is4In6() || a.Addr().Zone() != "" || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || a.String() != d.Upstream {
		return errors.New("DNS upstream requires a canonical IP:port")
	}
	if protocol == "tcp" && d.ServerName != "" {
		return errors.New("TLS identity on plaintext DNS")
	}
	if d.ServerName != "" {
		if len(d.ServerName) > 253 || strings.TrimSpace(d.ServerName) != d.ServerName || strings.HasSuffix(d.ServerName, ".") {
			return errors.New("invalid DNS TLS identity")
		}
		if ip, err := netip.ParseAddr(d.ServerName); err == nil {
			if ip.Zone() != "" || ip.Is4In6() {
				return errors.New("invalid DNS TLS IP identity")
			}
			return nil
		}
		for _, label := range strings.Split(d.ServerName, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("invalid DNS TLS hostname")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
					return errors.New("DNS TLS hostname requires ASCII/punycode")
				}
			}
		}
	}
	return nil
}
