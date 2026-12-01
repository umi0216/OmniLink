package certificates

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"
	"time"
)

// Material is local secret state. Never embed it in authority or API views.
type Material struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
}

type Info struct {
	Version   string    `json:"version"`
	Domains   []string  `json:"domains"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (m Material) Parse(now time.Time) (*tls.Certificate, Info, error) {
	bad := errors.New("certificate chain, private key, validity or server usage invalid")
	if len(m.Certificate) > 128<<10 || len(m.PrivateKey) > 32<<10 {
		return nil, Info{}, bad
	}
	c, e := tls.X509KeyPair([]byte(m.Certificate), []byte(m.PrivateKey))
	if e != nil || len(c.Certificate) == 0 || len(c.Certificate) > 8 {
		return nil, Info{}, bad
	}
	leaf, e := x509.ParseCertificate(c.Certificate[0])
	if e != nil || leaf.IsCA || !DomainsValid(leaf.DNSNames) || len(leaf.IPAddresses) > 0 || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, Info{}, bad
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, Info{}, bad
	}
	child := leaf
	for _, raw := range c.Certificate[1:] {
		parent, err := x509.ParseCertificate(raw)
		if err != nil || child.CheckSignatureFrom(parent) != nil || now.Before(parent.NotBefore) || !now.Before(parent.NotAfter) {
			return nil, Info{}, bad
		}
		child = parent
	}
	c.Leaf = leaf
	digest := sha256.Sum256([]byte(m.Certificate))
	return &c, Info{Version: hex.EncodeToString(digest[:]), Domains: slices.Clone(leaf.DNSNames), Issuer: leaf.Issuer.String(), NotBefore: leaf.NotBefore, ExpiresAt: leaf.NotAfter}, nil
}

func NewCSR(domains []string) (csr, key string, err error) {
	if !DomainsValid(domains) {
		return "", "", errors.New("invalid CSR domain scope")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: domains}, k)
	if err != nil {
		return "", "", err
	}
	private, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), nil
}

func CSRNames(raw string) ([]string, error) {
	if len(raw) > 32<<10 {
		return nil, errors.New("CSR too large")
	}
	b, rest := pem.Decode([]byte(raw))
	if b == nil || b.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		return nil, errors.New("invalid CSR")
	}
	c, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil || c.CheckSignature() != nil || !DomainsValid(c.DNSNames) || len(c.IPAddresses) > 0 || len(c.EmailAddresses) > 0 || len(c.URIs) > 0 {
		return nil, errors.New("CSR signature or names invalid")
	}
	return slices.Clone(c.DNSNames), nil
}
