package connectivity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

const packetQUICALPN = "omnilink-packet/1"

type QUICKey struct {
	certificate tls.Certificate
	public      ed25519.PublicKey
}

func NewQUICKey() (*QUICKey, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "OmniLink session"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return nil, err
	}
	return &QUICKey{certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, public: public}, nil
}
func (k *QUICKey) Public() string { return hex.EncodeToString(k.public) }
func (k *QUICKey) tlsConfig(remote string, provider bool) (*tls.Config, error) {
	return k.tlsConfigFor(remote, provider, packetQUICALPN)
}
func (k *QUICKey) tlsConfigFor(remote string, provider bool, alpn string) (*tls.Config, error) {
	if alpn != packetQUICALPN && alpn != frameQUICALPN {
		return nil, errors.New("unsupported QUIC semantics")
	}
	if k == nil || len(k.public) != ed25519.PublicKeySize || len(remote) != 64 {
		return nil, errors.New("QUIC identity and peer pin required")
	}
	pin, err := hex.DecodeString(remote)
	if err != nil || len(pin) != ed25519.PublicKeySize {
		return nil, errors.New("invalid QUIC peer pin")
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{k.certificate}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{alpn}, SessionTicketsDisabled: true, ServerName: "omnilink.invalid"}
	// Ephemeral certificates have no public DNS identity. Verification is an exact
	// authenticated-signaling key pin, on BOTH endpoints, after TLS key possession.
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if s.Version != tls.VersionTLS13 || s.NegotiatedProtocol != alpn || len(s.PeerCertificates) != 1 {
			return errors.New("QUIC peer authentication incomplete")
		}
		certificate := s.PeerCertificates[0]
		public, ok := certificate.PublicKey.(ed25519.PublicKey)
		now := time.Now()
		if !ok || subtle.ConstantTimeCompare(public, pin) != 1 || now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
			return errors.New("QUIC peer identity mismatch")
		}
		return nil
	}
	if provider {
		cfg.ClientAuth = tls.RequireAnyClientCert
	} else {
		cfg.InsecureSkipVerify = true
	} // replaced by mandatory exact pin above
	return cfg, nil
}
