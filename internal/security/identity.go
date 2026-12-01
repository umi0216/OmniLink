package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"stunturn/internal/httpx"
)

// IdentityALPN is an offered certificate-selection hint. Servers negotiate
// http/1.1, not this hint; node HTTP endpoints retain their own authentication.
const IdentityALPN = "omnilink-identity-v1"

func RandomID() string { return hex.EncodeToString(RandomBytes(24)) }

func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func TokenOK(actual, expected string) bool {
	a, b := sha256.Sum256([]byte(actual)), sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func NormalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("请填写完整 HTTPS 公网地址，包含控制台端口，不附加路径")
	}
	if u.Port() != "" {
		if _, err := net.LookupPort("tcp", u.Port()); err != nil {
			return "", errors.New("公网地址端口无效")
		}
	}
	u.Path = ""
	return u.String(), nil
}

func PinnedClient(origin, pin string) (*http.Client, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	if len(pin) != 64 {
		return nil, errors.New("入口证书指纹无效")
	}
	t := httpx.ControlTransport()
	t.ForceAttemptHTTP2 = false
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{IdentityALPN, "http/1.1"}, InsecureSkipVerify: true, // The explicit verifier below replaces system-root verification with the invitation's certificate pin.
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("入口没有提供证书")
			}
			cert := state.PeerCertificates[0]
			hash := sha256.Sum256(cert.Raw)
			if !TokenOK(hex.EncodeToString(hash[:]), pin) {
				return errors.New("公网证书指纹与入网码不一致")
			}
			roots := x509.NewCertPool()
			roots.AddCert(cert)
			intermediates := x509.NewCertPool()
			for _, other := range state.PeerCertificates[1:] {
				intermediates.AddCert(other)
			}
			_, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: u.Hostname(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		}}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
