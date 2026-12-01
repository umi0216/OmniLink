package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"stunturn/internal/certificates"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

func tlsMaterial(t *testing.T, domain string, serial int64) certificates.Material {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := x509.MarshalPKCS8PrivateKey(key)
	return certificates.Material{Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))}
}
func tlsAuthority(t *testing.T, owner, consumer *ClientManager) (certificates.Asset, certificates.Grant, *resourceState) {
	t.Helper()
	owner.identity.NodeID = "owner"
	consumer.identity.NodeID = "consumer"
	a := certificates.Asset{Ref: model.ResourceRef{Network: "test", ID: security.RandomID(), Revision: security.RandomID()}, Owner: "owner", OwnerKey: owner.certificateIdentity().Public().(ed25519.PublicKey), Name: "panel", Kind: "bundle", Domains: []string{"panel.example.com"}, Enabled: true}
	g := certificates.Grant{Ref: model.ResourceRef{Network: "test", ID: security.RandomID(), Revision: security.RandomID()}, Asset: a.Ref, Consumer: "consumer", ConsumerKey: consumer.certificateIdentity().Public().(ed25519.PublicKey), Domains: a.Domains, Usages: []string{"panel"}, SharePrivateKey: true, ExpiresAt: time.Now().Add(time.Hour), Enabled: true}
	v := &resourceState{Schema: 7, Network: "test", TLSAssets: []certificates.Asset{a}, TLSGrants: []certificates.Grant{g}}
	if e := v.validate(); e != nil {
		t.Fatal(e)
	}
	owner.acceptResourceView(v, time.Now().Add(time.Minute))
	consumer.acceptResourceView(v, time.Now().Add(time.Minute))
	return a, g, v
}
func TestCertificateTransferProofScopeAndRevocation(t *testing.T) {
	owner, consumer := managerFixture(t), managerFixture(t)
	a, g, v := tlsAuthority(t, owner, consumer)
	material := tlsMaterial(t, "panel.example.com", 1)
	if e := owner.certs.store.Update(func(d *certificates.Disk) error {
		d.Entries = []certificates.Entry{{ID: a.Ref.ID, Name: a.Name, Domains: a.Domains, Published: &a.Ref, Source: certificates.Source{Kind: "import"}, Material: material, Generation: 1}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	req := certificates.Request{Grant: g.Ref, Consumer: g.Consumer, Domain: "panel.example.com", Usage: "panel"}
	key, _ := req.Sign(consumer.certificateIdentity())
	r := call(http.HandlerFunc(owner.certificateTransfer), "POST", "/", req, nil)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if strings.Contains(r.Body.String(), "PRIVATE KEY") {
		t.Fatal("plaintext private key leaked")
	}
	var env certificates.Envelope
	json.Unmarshal(r.Body.Bytes(), &env)
	b, e := certificates.Open(req, key, env, a.OwnerKey)
	if e != nil {
		t.Fatal(e)
	}
	var payload certificatePayload
	json.Unmarshal(b, &payload)
	if payload.Material.PrivateKey != material.PrivateKey {
		t.Fatal("material not transferred")
	}
	view := call(owner.Handler(), "GET", "/api/tls", nil, clientLogin(t, owner))
	if strings.Contains(view.Body.String(), "PRIVATE KEY") {
		t.Fatal("query exposed key")
	}
	revoked := cloneResources(t, v)
	revoked.TLSGrants[0].Enabled = false
	owner.acceptResourceView(revoked, time.Now().Add(time.Minute))
	r = call(http.HandlerFunc(owner.certificateTransfer), "POST", "/", req, nil)
	if r.Code != 403 {
		t.Fatal("revoked transfer", r.Code)
	}
	owner.acceptResourceView(v, time.Now().Add(time.Minute))
	owner.bindings.lease.Revoke()
	r = call(http.HandlerFunc(owner.certificateTransfer), "POST", "/", req, nil)
	if r.Code != 403 {
		t.Fatal("expired cache transfer", r.Code)
	}
}
func TestCertificateResourceViewIsolationAndTransition(t *testing.T) {
	owner, consumer := managerFixture(t), managerFixture(t)
	_, g, v := tlsAuthority(t, owner, consumer)
	other := g
	other.Ref.ID = security.RandomID()
	other.Consumer = "other"
	v.TLSGrants = append(v.TLSGrants, other)
	filtered := resourceViewFor(v, "consumer")
	if len(filtered.TLSGrants) != 1 || filtered.TLSGrants[0].Consumer != "consumer" {
		t.Fatal("foreign grants leaked")
	}
	if len(resourceViewFor(v, "owner").TLSGrants) != 2 {
		t.Fatal("owner missing grants")
	}
	next := cloneResources(t, v)
	next.TLSAssets[0].Domains = []string{"other.example.com"}
	if certificateTransition(v, next) == nil {
		t.Fatal("mutable asset scope")
	}
	next = cloneResources(t, v)
	next.TLSAssets[0].Enabled = false
	if certificateTransition(v, next) != nil {
		t.Fatal("revocation rejected")
	}
	if certificateTransition(next, v) == nil {
		t.Fatal("reactivation accepted")
	}
	raw, _ := json.Marshal(DiskState{Resources: v})
	if bytes.Contains(raw, []byte(`"private_key":`)) {
		t.Fatal("authority contains key")
	}
}
func TestPanelHotTLSIdentityIsolationAndRollback(t *testing.T) {
	m := managerFixture(t)
	one := tlsMaterial(t, "panel.example.com", 10)
	two := tlsMaterial(t, "panel.example.com", 11)
	identity, _, _ := tlsMaterial(t, "identity.example.com", 90).Parse(time.Now())
	id := security.RandomID()
	if e := m.certs.store.Update(func(d *certificates.Disk) error {
		d.Entries = []certificates.Entry{{ID: id, Name: "panel", Domains: []string{"panel.example.com"}, Source: certificates.Source{Kind: "import"}, Material: one, Generation: 1}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	auth := clientLogin(t, m)
	p := certificates.Panel{Enabled: true, Domain: "panel.example.com", Asset: id, Mode: "existing"}
	bad := p
	bad.Domain = "other.example.com"
	if r := call(m.Handler(), "POST", "/api/panel/plan", bad, auth); r.Code != 409 {
		t.Fatal("SAN mismatch accepted")
	}
	r := call(m.Handler(), "POST", "/api/panel/apply", p, auth)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	pending := m.certs.store.Snapshot().Pending
	srv := httptest.NewUnstartedServer(m.panelGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })))
	srv.TLS = m.panelTLS(*identity)
	srv.TLS.Certificates = []tls.Certificate{*identity}
	srv.StartTLS()
	defer srv.Close()
	dial := func(alpn []string) *tls.Conn {
		t.Helper()
		c, e := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{ServerName: p.Domain, InsecureSkipVerify: true, NextProtos: alpn})
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	c := dial(nil)
	if c.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != 10 {
		t.Fatal("browser certificate mismatch")
	}
	stable := dial([]string{security.IdentityALPN, "http/1.1"})
	if stable.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != 90 {
		t.Fatal("identity changed with browser certificate")
	}
	if stable.ConnectionState().NegotiatedProtocol != "http/1.1" {
		t.Fatal("identity hint negotiated as a new HTTP protocol")
	}
	if _, e := io.WriteString(stable, "GET /node-api/test HTTP/1.1\r\nHost: panel.example.com\r\nConnection: close\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(stable)
	if e != nil || !bytes.Contains(body, []byte("200 OK")) {
		t.Fatal("identity HTTP failed after TLS handshake", e, string(body))
	}
	stable.Close()
	if e := m.certs.store.Update(func(d *certificates.Disk) error { d.Entries[0].Material = two; d.Entries[0].Generation++; return nil }); e != nil {
		t.Fatal(e)
	}
	next := dial(nil)
	if next.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != 11 {
		t.Fatal("renewal not hot loaded")
	}
	next.Close()
	if _, e := io.WriteString(c, "GET / HTTP/1.1\r\nHost: panel.example.com\r\nConnection: close\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(c)
	c.Close()
	if e != nil || !bytes.Contains(b, []byte("200 OK")) {
		t.Fatal("renewal closed existing TLS", e)
	}
	r = call(m.Handler(), "POST", "/api/panel/rollback", map[string]string{"token": pending.Token}, auth)
	if r.Code != 200 || m.certs.store.Snapshot().Panel.Enabled {
		t.Fatal("rollback failed", r.Code)
	}
}
func TestPanelAuthorizationOnExistingHTTPConnection(t *testing.T) {
	owner, m := managerFixture(t), managerFixture(t)
	a, g, v := tlsAuthority(t, owner, m)
	s := certificates.Selection{Asset: a.Ref.ID, Domain: "panel.example.com", Usage: "panel"}
	_ = m.certs.store.Update(func(d *certificates.Disk) error {
		d.Received = []certificates.Received{{Asset: a.Ref, Grant: g.Ref, Selection: s, Material: tlsMaterial(t, s.Domain, 1)}}
		d.Panel = certificates.Panel{Enabled: true, Domain: s.Domain, Asset: s.Asset, Mode: "existing"}
		return nil
	})
	h := m.panelGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	if r := call(h, "GET", "https://panel.example.com/", nil, nil); r.Code != 200 {
		t.Fatal(r.Code)
	}
	revoked := cloneResources(t, v)
	revoked.TLSGrants[0].Enabled = false
	m.acceptResourceView(revoked, time.Now().Add(time.Minute))
	if r := call(h, "GET", "https://panel.example.com/", nil, nil); r.Code != 503 {
		t.Fatal("revoked authorization bypassed", r.Code)
	}
	m.acceptResourceView(v, time.Now().Add(time.Minute))
	if _, _, e := m.selectCertificate(certificates.Selection{Asset: s.Asset, Domain: s.Domain, Usage: "proxy"}); e == nil {
		t.Fatal("usage escalation")
	}
	m.bindings.lease.Revoke()
	if _, _, e := m.selectCertificate(s); e == nil {
		t.Fatal("expired cache accepted")
	}
}

func TestCertificateIssuerKeepsConsumerPrivateKeyAndResumes(t *testing.T) {
	owner, consumer := managerFixture(t), managerFixture(t)
	a, g, v := tlsAuthority(t, owner, consumer)
	a.Kind = "issuer"
	g.SharePrivateKey = false
	v.TLSAssets[0] = a
	v.TLSGrants[0] = g
	owner.acceptResourceView(v, time.Now().Add(time.Minute))
	_ = owner.certs.store.Update(func(d *certificates.Disk) error {
		d.Entries = []certificates.Entry{{ID: a.Ref.ID, Name: "issuer", Domains: a.Domains, Source: certificates.Source{Kind: "issuer", Zone: "example.com", Email: "admin@example.com"}, Published: &a.Ref, Generation: 1}}
		return nil
	})
	csr, key, e := certificates.NewCSR(a.Domains)
	if e != nil {
		t.Fatal(e)
	}
	req := certificates.Request{Grant: g.Ref, Consumer: g.Consumer, Domain: a.Domains[0], Usage: "panel", CSR: csr}
	ephemeral, _ := req.Sign(consumer.certificateIdentity())
	decode := func() certificatePayload {
		t.Helper()
		r := call(http.HandlerFunc(owner.certificateTransfer), "POST", "/", req, nil)
		if r.Code != 200 {
			t.Fatal(r.Code, r.Body.String())
		}
		var env certificates.Envelope
		json.Unmarshal(r.Body.Bytes(), &env)
		raw, e := certificates.Open(req, ephemeral, env, a.OwnerKey)
		if e != nil {
			t.Fatal(e)
		}
		var payload certificatePayload
		json.Unmarshal(raw, &payload)
		return payload
	}
	if !decode().Pending || len(owner.certs.store.Snapshot().Issuances) != 1 {
		t.Fatal("missing pending CSR job")
	}
	decode()
	if len(owner.certs.store.Snapshot().Issuances) != 1 {
		t.Fatal("duplicate CSR issuance")
	}
	reopened, e := openCertificateRuntime(owner.config.StatePath + ".certificates.json")
	if e != nil {
		t.Fatal(e)
	}
	owner.certs = reopened
	caMaterial := tlsMaterial(t, "issuer.example.com", 100)
	caTLS, _, _ := caMaterial.Parse(time.Now())
	ca := caTLS.Leaf
	ca.IsCA = true
	ca.BasicConstraintsValid = true
	ca.KeyUsage = x509.KeyUsageCertSign
	caRaw, e := x509.CreateCertificate(rand.Reader, ca, ca, ca.PublicKey, caTLS.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, _ = x509.ParseCertificate(caRaw)
	owner.issueCSR = func(_ context.Context, source certificates.Source, domain, raw string) (string, error) {
		if strings.Contains(raw, "PRIVATE KEY") || source.Zone != "example.com" {
			t.Fatal("issuer received secrets or wrong zone")
		}
		block, _ := pem.Decode([]byte(raw))
		request, _ := x509.ParseCertificateRequest(block.Bytes)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(101), DNSNames: request.DNSNames, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, request.PublicKey, caTLS.PrivateKey)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caRaw})), e
	}
	owner.runCertificateIssuance(context.Background())
	payload := decode()
	if payload.Pending || payload.Material.PrivateKey != "" {
		t.Fatal("issuer leaked key or did not finish")
	}
	payload.Material.PrivateKey = key
	if _, _, e = payload.Material.Parse(time.Now()); e != nil {
		t.Fatal("consumer CSR key mismatch", e)
	}
	payload.Material.PrivateKey = caMaterial.PrivateKey
	if _, _, e = payload.Material.Parse(time.Now()); e == nil {
		t.Fatal("issuer key matched consumer certificate")
	}
	v.TLSGrants[0].Enabled = false
	owner.acceptResourceView(v, time.Now().Add(time.Minute))
	r := call(http.HandlerFunc(owner.certificateTransfer), "POST", "/", req, nil)
	if r.Code != 403 {
		t.Fatal("completed job bypassed revocation")
	}
}

func TestCertificateStoreFailureDoesNotDisableNode(t *testing.T) {
	m := managerFixture(t)
	if e := os.WriteFile(m.config.StatePath+".certificates.json", []byte("damaged"), 0600); e != nil {
		t.Fatal(e)
	}
	restored, e := NewClientManager(m.config)
	if e != nil {
		t.Fatal("optional certificate store stopped node", e)
	}
	if restored.certs != nil {
		t.Fatal("corrupt material accepted")
	}
	auth := clientLogin(t, restored)
	if r := call(restored.Handler(), "GET", "/api/tls", nil, auth); r.Code != 503 {
		t.Fatal(r.Code)
	}
	if r := call(restored.Handler(), "GET", "/api/state", nil, auth); r.Code != 200 {
		t.Fatal("identity management unavailable", r.Code)
	}
	identity, _, _ := tlsMaterial(t, "identity.example.com", 1).Parse(time.Now())
	got, e := restored.panelTLS(*identity).GetCertificate(&tls.ClientHelloInfo{ServerName: "panel.example.com"})
	if e != nil || got.Leaf.SerialNumber.Int64() != 1 {
		t.Fatal("identity fallback unavailable", e)
	}
}

func TestCertificateControlFailureMatrix(t *testing.T) {
	_, gateways, _, stop := replicatedCoordinators(t)
	for _, g := range gateways {
		g.config.ResourceContracts = true
	}
	owner, consumer := managerFixture(t), managerFixture(t)
	a, grant, v := tlsAuthority(t, owner, consumer)
	v.Network = "authority-fault-network"
	a.Ref.Network = v.Network
	grant.Ref.Network = v.Network
	grant.Asset = a.Ref
	v.TLSAssets[0] = a
	v.TLSGrants[0] = grant
	if e := gateways[0].store.update(func(d *DiskState) error {
		d.Resources = v
		d.Nodes = []EnrolledNode{{ID: a.Owner, Name: "owner", PublicKey: base64.RawURLEncoding.EncodeToString(a.OwnerKey), Token: security.RandomID()}, {ID: grant.Consumer, Name: "consumer", PublicKey: base64.RawURLEncoding.EncodeToString(grant.ConsumerKey), Token: testToken}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	owner.acceptResourceView(v, time.Now().Add(time.Minute))
	gateways[0].local = owner
	_ = owner.certs.store.Update(func(d *certificates.Disk) error {
		d.Entries = []certificates.Entry{{ID: a.Ref.ID, Name: a.Name, Domains: a.Domains, Source: certificates.Source{Kind: "import"}, Material: tlsMaterial(t, a.Domains[0], 1), Published: &a.Ref, Generation: 1}}
		return nil
	})
	request := func() int {
		t.Helper()
		req := certificates.Request{Grant: grant.Ref, Consumer: grant.Consumer, Usage: "panel", Domain: a.Domains[0]}
		_, e := req.Sign(consumer.certificateIdentity())
		if e != nil {
			t.Fatal(e)
		}
		r := call(gateways[0].ConsoleHandler(), "POST", "/node-api/certificates/transfer/"+a.Owner, req, map[string]string{"Authorization": "Bearer " + testToken, "X-Node-ID": grant.Consumer})
		return r.Code
	}
	if code := request(); code != 200 {
		t.Fatal("initial transfer", code)
	}
	var leader *Gateway
	for _, g := range gateways {
		if g.cluster.Quorum() == nil {
			leader = g
		}
	}
	if leader == nil {
		t.Fatal("missing leader")
	}
	target := "c"
	if leader.cluster.Configuration().ID == target {
		target = "b"
	}
	if e := leader.cluster.Transfer(target); e != nil {
		t.Fatal(e)
	}
	if code := request(); code != 200 {
		t.Fatal("leader transfer blocked TLS material", code)
	}
	stop(1)
	stop(2)
	waitFor(t, func() bool { return gateways[0].cluster.Quorum() != nil })
	if code := request(); code != 200 {
		t.Fatal("minority blocked authorized material", code)
	}
	cookie, csrf := login(t, gateways[0])
	r := call(gateways[0].ConsoleHandler(), "POST", "/api/resources/certificates/grants", certificateGrantRequest{ID: security.RandomID(), Asset: a.Ref, Consumer: grant.Consumer, Domains: a.Domains, Usages: []string{"panel"}, SharePrivateKey: true, ExpiresAt: time.Now().Add(time.Hour)}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if r.Code < 400 {
		t.Fatal("minority accepted authority write", r.Code)
	}
	owner.bindings.lease.Revoke()
	if code := request(); code != 403 {
		t.Fatal("expired authorization cache accepted", code)
	}
}
