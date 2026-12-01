package certificates

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"stunturn/internal/model"
)

func fixture(t *testing.T) (Asset, Grant, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	op, ok, _ := ed25519.GenerateKey(rand.Reader)
	cp, ck, _ := ed25519.GenerateKey(rand.Reader)
	a := Asset{Ref: model.ResourceRef{Network: "test", ID: "asset", Revision: "one"}, Owner: "owner", OwnerKey: op, Name: "test", Kind: "bundle", Domains: []string{"*.example.com", "example.com"}, Enabled: true}
	g := Grant{Ref: model.ResourceRef{Network: "test", ID: "grant", Revision: "one"}, Asset: a.Ref, Consumer: "consumer", ConsumerKey: cp, Domains: a.Domains, Usages: []string{"panel"}, SharePrivateKey: true, ExpiresAt: time.Now().Add(time.Hour), Enabled: true}
	return a, g, ok, ck
}
func TestScopeAndSignedEncryptedTransfer(t *testing.T) {
	a, g, owner, consumer := fixture(t)
	if a.Validate() != nil || g.Validate(a) != nil {
		t.Fatal("fixture invalid")
	}
	r := Request{Grant: g.Ref, Consumer: g.Consumer, Usage: "panel", Domain: "panel.example.com"}
	key, e := r.Sign(consumer)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Verify(g, a, time.Now()); e != nil {
		t.Fatal(e)
	}
	sealed, e := Seal(r, []byte("private material"), owner)
	if e != nil {
		t.Fatal(e)
	}
	plain, e := Open(r, key, sealed, a.OwnerKey)
	if e != nil || string(plain) != "private material" {
		t.Fatal(e)
	}
	changed := r
	changed.Domain = "other.example.com"
	if changed.Verify(g, a, time.Now()) == nil {
		t.Fatal("unsigned domain change accepted")
	}
	if _, e = Open(changed, key, sealed, a.OwnerKey); e == nil {
		t.Fatal("response context substitution accepted")
	}
	forged, _ := Seal(r, []byte("forged"), consumer)
	if _, e = Open(r, key, forged, a.OwnerKey); e == nil {
		t.Fatal("relay forged owner response")
	}
	if r.Verify(g, a, time.Now().Add(3*time.Minute)) == nil {
		t.Fatal("stale request")
	}
	g.Enabled = false
	if r.Verify(g, a, time.Now()) == nil {
		t.Fatal("revoked grant")
	}
	g.Enabled = true
	g.Domains = []string{"panel.example.com"}
	if g.Validate(a) == nil {
		t.Fatal("shared private key mislabeled as restricted to one SAN")
	}
	if Covers("*.example.com", "a.b.example.com") || Covers("*.example.com", "example.com") {
		t.Fatal("wildcard expansion")
	}
}
func TestIndependentCSRAndMaterialValidation(t *testing.T) {
	csr, key, e := NewCSR([]string{"panel.example.com"})
	if e != nil {
		t.Fatal(e)
	}
	names, e := CSRNames(csr)
	if e != nil || len(names) != 1 || names[0] != "panel.example.com" {
		t.Fatal(e)
	}
	b, _ := pem.Decode([]byte(csr))
	req, _ := x509.ParseCertificateRequest(b.Bytes)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caRaw, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	ca, _ = x509.ParseCertificate(caRaw)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: names, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca, req.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	m := Material{Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caRaw})), PrivateKey: key}
	c, info, e := m.Parse(now)
	if e != nil || c.Leaf.VerifyHostname(names[0]) != nil || info.Version == "" {
		t.Fatal(e)
	}
	if _, _, e = m.Parse(now.Add(time.Hour)); e == nil {
		t.Fatal("expired certificate")
	}
	_, other, _ := NewCSR(names)
	m.PrivateKey = other
	if _, _, e = m.Parse(now); e == nil {
		t.Fatal("mismatched key")
	}
}
func TestStoreRestartsRollbackPendingPanelAndProtectSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certificates.json")
	s, e := OpenStore(path)
	if e != nil {
		t.Fatal(e)
	}
	e = s.Update(func(d *Disk) error {
		d.Panel = Panel{Enabled: true, Domain: "new.example.com"}
		d.Pending = &PendingPanel{Previous: Panel{Enabled: true, Domain: "old.example.com"}, Deadline: time.Now().Add(time.Minute)}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("secret state permissions")
	}
	s, e = OpenStore(path)
	if e != nil {
		t.Fatal(e)
	}
	if s.Snapshot().Pending != nil || s.Snapshot().Panel.Domain != "old.example.com" {
		t.Fatal("unconfirmed switch survived restart")
	}
}
