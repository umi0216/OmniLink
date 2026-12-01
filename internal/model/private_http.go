package model

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

// PrivateHTTP has no host listener. Requests enter only through an authenticated
// Stream executor backed by ServiceDefinition, AccessGrant and AccessBinding.
type PrivateHTTP struct {
	Domain           string        `json:"domain,omitempty"`
	Path             string        `json:"path"`
	StripPrefix      bool          `json:"strip_prefix,omitempty"`
	TLS              bool          `json:"tls,omitempty"`
	CertificateAsset string        `json:"certificate_asset,omitempty"`
	Backends         []HTTPBackend `json:"backends"`
}
type HTTPBackend struct {
	Target  string `json:"target"`
	Scheme  string `json:"scheme"`
	TLSName string `json:"tls_name,omitempty"`
	Weight  int    `json:"weight"`
}

func (p PrivateHTTP) Validate() error {
	if p.Path == "" || !strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?#\\\r\n") || len(p.Path) > 1024 || len(p.Backends) < 1 || len(p.Backends) > 16 {
		return errors.New("invalid private HTTP path or backends")
	}
	if p.Domain != "" && !validHTTPName(p.Domain) || p.TLS && p.Domain == "" || !p.TLS && p.CertificateAsset != "" || len(p.CertificateAsset) > 128 {
		return errors.New("invalid private HTTP certificate domain")
	}
	for _, b := range p.Backends {
		host, port, err := net.SplitHostPort(b.Target)
		ip := net.ParseIP(host)
		n, e := strconv.Atoi(port)
		if err != nil || e != nil || n < 1 || n > 65535 || ip == nil || ip.IsUnspecified() || (!ip.IsPrivate() && !ip.IsLoopback()) || (b.Scheme != "http" && b.Scheme != "https") || b.Weight < 1 || b.Weight > 100 || b.TLSName != "" && !validHTTPName(b.TLSName) {
			return errors.New("private HTTP backend requires a fixed private IP and port")
		}
	}
	return nil
}
func validHTTPName(s string) bool      { return ValidDomain(s) && !strings.HasPrefix(s, "*.") }
func FixedStreamKind(kind string) bool { return kind == "port" || kind == "private-http" }

// This protocol address identifies the service, and must never be DNS-resolved.
func PrivateHTTPTarget(id string) string { return "svc-" + id + ".omnilink.invalid:80" }
