package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"stunturn/internal/certificates"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

type certificateRuntime struct {
	store      *certificates.Store
	syncMu     sync.Mutex
	syncError  string
	syncDigest string
	mu         sync.Mutex
	parsed     map[[32]byte]parsedCertificate
}

type parsedCertificate struct {
	certificate *tls.Certificate
	info        certificates.Info
	until       time.Time
}

func (c *certificateRuntime) parseMaterial(material certificates.Material) (*tls.Certificate, certificates.Info, error) {
	hash := sha256.Sum256([]byte(material.Certificate + "\x00" + material.PrivateKey))
	now := time.Now()
	c.mu.Lock()
	cached, ok := c.parsed[hash]
	c.mu.Unlock()
	if ok {
		if now.Before(cached.info.NotBefore) || !now.Before(cached.until) {
			return nil, certificates.Info{}, errors.New("certificate expired")
		}
		return cached.certificate, cached.info, nil
	}
	cert, info, e := material.Parse(now)
	if e != nil {
		return nil, info, e
	}
	until := info.ExpiresAt
	for _, raw := range cert.Certificate[1:] {
		parent, e := x509.ParseCertificate(raw)
		if e != nil {
			return nil, info, e
		}
		if parent.NotAfter.Before(until) {
			until = parent.NotAfter
		}
	}
	c.mu.Lock()
	if len(c.parsed) >= 256 {
		clear(c.parsed)
	}
	c.parsed[hash] = parsedCertificate{cert, info, until}
	c.mu.Unlock()
	return cert, info, nil
}

func openCertificateRuntime(path string) (*certificateRuntime, error) {
	s, e := certificates.OpenStore(path)
	return &certificateRuntime{store: s, parsed: map[[32]byte]parsedCertificate{}}, e
}
func (m *ClientManager) certificateView() *resourceState {
	if m.bindings == nil {
		return nil
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	if !m.bindings.lease.Valid(time.Now()) {
		return nil
	}
	return m.bindings.view
}
func (m *ClientManager) certificateAllowed(s certificates.Selection, asset model.ResourceRef, grant model.ResourceRef) bool {
	v := m.certificateView()
	a, ok := v.tlsAsset(asset.ID)
	if !ok || a.Ref != asset || !a.Enabled {
		return false
	}
	node := m.snapshot().NodeID
	if a.Owner == node && grant.ID == "" {
		return certificates.Within(a.Domains, []string{s.Domain})
	}
	g, ok := v.tlsGrant(grant.ID)
	return ok && g.Ref == grant && g.Allows(a, node, s.Usage, s.Domain, time.Now())
}
func (m *ClientManager) selectCertificate(s certificates.Selection) (*tls.Certificate, certificates.Info, error) {
	if m.certs == nil {
		return nil, certificates.Info{}, errors.New("certificate store unavailable")
	}
	d := m.certs.store.Snapshot()
	type candidate struct {
		id       string
		material certificates.Material
	}
	var candidates []candidate
	for _, e := range d.Entries {
		if e.Source.Kind == "issuer" || (s.Asset != "" && s.Asset != e.ID) || !certificates.Within(e.Domains, []string{s.Domain}) {
			continue
		}
		if e.Published != nil && !m.certificateAllowed(s, *e.Published, model.ResourceRef{}) {
			continue
		}
		candidates = append(candidates, candidate{e.ID, e.Material})
	}
	for _, e := range d.Received {
		if s.Asset != "" && s.Asset != e.Asset.ID || e.Selection.Domain != s.Domain || e.Selection.Usage != s.Usage || !m.certificateAllowed(s, e.Asset, e.Grant) {
			continue
		}
		candidates = append(candidates, candidate{e.Asset.ID, e.Material})
	}
	// Stable order makes automatic matching reproducible across renewals.
	slices.SortFunc(candidates, func(a, b candidate) int { return strings.Compare(a.id, b.id) })
	for _, e := range candidates {
		cert, info, err := m.certs.parseMaterial(e.material)
		if err != nil || cert.Leaf.VerifyHostname(s.Domain) != nil {
			continue
		}
		return cert, info, nil
	}

	return nil, certificates.Info{}, errors.New("没有已授权且匹配域名的有效证书")
}
func (m *ClientManager) panelTLS(identity tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if slices.Contains(h.SupportedProtos, security.IdentityALPN) || m.certs == nil {
			return &identity, nil
		}
		p := m.certs.store.Snapshot().Panel
		if p.Enabled && strings.EqualFold(h.ServerName, p.Domain) {
			c, _, e := m.selectCertificate(certificates.Selection{Asset: p.Asset, Domain: p.Domain, Usage: "panel"})
			return c, e
		}
		return &identity, nil
	}}
}
func (m *ClientManager) panelGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.certs != nil {
			p := m.certs.store.Snapshot().Panel
			host := r.Host
			if h, _, e := net.SplitHostPort(host); e == nil {
				host = h
			}
			if p.Enabled && strings.EqualFold(host, p.Domain) && !(strings.HasPrefix(r.URL.Path, "/node-api/") || strings.HasPrefix(r.URL.Path, "/internal/omnilink/") || r.URL.Path == "/cluster/transport") {
				if _, _, e := m.selectCertificate(certificates.Selection{Asset: p.Asset, Domain: p.Domain, Usage: "panel"}); e != nil {
					httpx.Error(w, 503, e)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
func (m *ClientManager) panelAPI(w http.ResponseWriter, r *http.Request) {
	if m.certs == nil {
		httpx.Error(w, 503, errors.New("certificate store unavailable"))
		return
	}
	if r.Method == "GET" {
		d := m.certs.store.Snapshot()
		httpx.Reply(w, 200, map[string]any{"panel": d.Panel, "pending": d.Pending, "listen": m.config.Listen, "ingress443": m.config.CertificateHelper != "", "error": m.certificateSyncError()})
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	op := r.PathValue("id")
	if op == "confirm" || op == "rollback" {
		var in struct {
			Token string `json:"token"`
		}
		if e := httpx.Decode(w, r, &in); e != nil {
			httpx.Error(w, 400, e)
			return
		}
		e := m.certs.store.Update(func(d *certificates.Disk) error {
			if d.Pending == nil || !security.TokenOK(in.Token, d.Pending.Token) || !time.Now().Before(d.Pending.Deadline) {
				return errors.New("切换已过期")
			}
			if op == "rollback" {
				d.Panel = d.Pending.Previous
			}
			d.Pending = nil
			return nil
		})
		if e != nil {
			httpx.Error(w, 409, e)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
		return
	}
	var p certificates.Panel
	if e := httpx.Decode(w, r, &p); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	p.Domain = strings.ToLower(strings.TrimSpace(p.Domain))
	if p.Mode == "" {
		p.Mode = "existing"
	}
	if (p.Mode != "existing" && p.Mode != "ingress443") || (p.Enabled && (!certificates.ValidDomain(p.Domain) || strings.HasPrefix(p.Domain, "*."))) {
		httpx.Error(w, 400, errors.New("选择当前监听端口和具体域名"))
		return
	}
	var info certificates.Info
	if p.Enabled {
		_, i, e := m.selectCertificate(certificates.Selection{Asset: p.Asset, Domain: p.Domain, Usage: "panel"})
		if e != nil {
			httpx.Error(w, 409, e)
			return
		}
		info = i
	}
	if p.Enabled && p.Mode == "ingress443" {
		if e := m.syncCertificateIngress(r.Context(), &p, true); e != nil {
			httpx.Error(w, 409, e)
			return
		}
	}
	if op == "plan" {
		httpx.Reply(w, 200, map[string]any{"panel": p, "certificate": info, "rollback_seconds": 90})
		return
	}
	if op != "apply" {
		http.NotFound(w, r)
		return
	}
	e := m.certs.store.Update(func(d *certificates.Disk) error {
		if d.Pending != nil {
			return errors.New("请先确认或撤回上次切换")
		}
		d.Pending = &certificates.PendingPanel{Previous: d.Panel, Token: security.RandomID(), Deadline: time.Now().Add(90 * time.Second)}
		d.Panel = p
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	if e = m.syncCertificateIngress(r.Context(), nil, false); e != nil {
		_ = m.certs.store.Update(func(d *certificates.Disk) error {
			if d.Pending != nil {
				d.Panel = d.Pending.Previous
				d.Pending = nil
			}
			return nil
		})
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, m.certs.store.Snapshot().Pending)
}
func (m *ClientManager) certificatesAPI(w http.ResponseWriter, r *http.Request) {
	if m.certs == nil {
		httpx.Error(w, 503, errors.New("certificate store unavailable"))
		return
	}
	if r.Method == "GET" {
		d := m.certs.store.Snapshot()
		rows := []map[string]any{}
		for _, e := range d.Entries {
			_, info, err := e.Material.Parse(time.Now())
			msg := e.Error
			if err != nil && e.Source.Kind != "issuer" {
				msg = err.Error()
			}
			rows = append(rows, map[string]any{"id": e.ID, "name": e.Name, "domains": e.Domains, "source": e.Source, "published": e.Published, "generation": e.Generation, "info": info, "error": msg})
		}
		received := []map[string]any{}
		for _, e := range d.Received {
			_, info, _ := e.Material.Parse(time.Now())
			received = append(received, map[string]any{"asset": e.Asset, "grant": e.Grant, "selection": e.Selection, "info": info, "error": e.Error, "authorized": m.certificateAllowed(e.Selection, e.Asset, e.Grant)})
		}
		v := m.certificateView()
		var assets []certificates.Asset
		var grants []certificates.Grant
		if v != nil {
			assets = v.TLSAssets
			grants = v.TLSGrants
		}
		httpx.Reply(w, 200, map[string]any{"issuer_available": m.config.CertificateHelper != "", "node_id": m.snapshot().NodeID, "entries": rows, "received": received, "assets": assets, "grants": grants})
		return
	}
	id := r.PathValue("id")
	if r.Method == "DELETE" {
		e := m.certs.store.Update(func(d *certificates.Disk) error {
			for i, e := range d.Entries {
				if e.ID == id {
					if e.Published != nil {
						a, ok := m.certificateView().tlsAsset(e.Published.ID)
						if !ok || a.Enabled {
							return errors.New("请先停用证书资源并解除使用")
						}
					}
					if d.Panel.Enabled && (d.Panel.Asset == id || d.Panel.Asset == "") {
						return errors.New("请先解除面板证书绑定")
					}
					d.Entries = append(d.Entries[:i], d.Entries[i+1:]...)
					return nil
				}
			}
			found := false
			for _, x := range d.Received {
				if x.Grant.ID == id {
					found = true
					if d.Panel.Enabled && d.Panel.Domain == x.Selection.Domain && x.Selection.Usage == "panel" && (d.Panel.Asset == "" || d.Panel.Asset == x.Asset.ID) {
						return errors.New("请先解除面板证书绑定")
					}
				}
			}
			if found {
				d.Received = slices.DeleteFunc(d.Received, func(x certificates.Received) bool { return x.Grant.ID == id })
				return nil
			}
			return errors.New("certificate missing")
		})
		if e != nil {
			httpx.Error(w, 409, e)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
		return
	}
	if r.Method != "POST" && r.Method != "PUT" {
		w.WriteHeader(405)
		return
	}
	if id == "publish" {
		m.publishLocalCertificate(w, r)
		return
	}
	if id == "receive" {
		m.receiveCertificateAPI(w, r)
		return
	}
	if id != "" && !dnsJobPattern.MatchString(id) {
		httpx.Error(w, 400, errors.New("invalid local certificate ID"))
		return
	}
	var in struct {
		Name     string                `json:"name"`
		Material certificates.Material `json:"material"`
		Source   certificates.Source   `json:"source"`
		Domains  []string              `json:"domains"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	if in.Name == "" || len(in.Name) > 100 {
		httpx.Error(w, 400, errors.New("证书名称必填"))
		return
	}
	if in.Source.Kind == "" {
		in.Source.Kind = "import"
	}
	if in.Source.Kind != "import" && in.Source.Kind != "issuer" {
		httpx.Error(w, 400, errors.New("invalid certificate source"))
		return
	}
	if in.Source.Kind == "issuer" {
		if m.config.CertificateHelper == "" {
			httpx.Error(w, 409, errors.New("请在已配置 DNS API 的节点声明签发能力"))
			return
		}
		if !certificates.DomainsValid(in.Domains) || !certificates.ValidDomain(in.Source.Zone) || in.Source.Email == "" {
			httpx.Error(w, 400, errors.New("issuer requires domains, DNS zone and ACME email"))
			return
		}
		if strings.HasPrefix(in.Source.Zone, "*.") {
			httpx.Error(w, 400, errors.New("DNS 区域不能使用通配符"))
			return
		}
		for _, domain := range in.Domains {
			base := strings.TrimPrefix(domain, "*.")
			if base != in.Source.Zone && !strings.HasSuffix(base, "."+in.Source.Zone) {
				httpx.Error(w, 400, errors.New("域名范围不属于 DNS 区域"))
				return
			}
		}
		in.Material = certificates.Material{}
	} else {
		_, info, e := in.Material.Parse(time.Now())
		if e != nil {
			httpx.Error(w, 400, e)
			return
		}
		in.Domains = info.Domains
	}
	slices.Sort(in.Domains)
	if id == "" {
		id = security.RandomID()
	}
	e := m.certs.store.Update(func(d *certificates.Disk) error {
		for i, old := range d.Entries {
			if old.ID != id {
				continue
			}
			if !slices.Equal(old.Domains, in.Domains) || old.Source.Kind != in.Source.Kind {
				return errors.New("续期不能改变证书域名或来源，请新增证书")
			}
			old.Material = in.Material
			old.Source = in.Source
			old.Name = in.Name
			old.Generation++
			d.Entries[i] = old
			return nil
		}
		if r.Method == "PUT" {
			return errors.New("certificate missing")
		}
		d.Entries = append(d.Entries, certificates.Entry{ID: id, Name: in.Name, Domains: in.Domains, Source: in.Source, Material: in.Material, Generation: 1})
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, map[string]string{"id": id})
}
func (m *ClientManager) publishLocalCertificate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	entry, ok := m.certs.store.Entry(in.ID)
	if !ok {
		http.NotFound(w, r)
		return
	}
	kind := "bundle"
	if entry.Source.Kind == "issuer" {
		kind = "issuer"
	}
	b, e := m.resourceRequest(r.Context(), "POST", "/node-api/certificates/publish", certificatePublish{entry.ID, entry.Name, kind, entry.Domains})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	var a certificates.Asset
	if e = json.Unmarshal(b, &a); e != nil || a.Ref.ID != entry.ID {
		httpx.Error(w, 502, errors.New("invalid publish response"))
		return
	}
	e = m.certs.store.Update(func(d *certificates.Disk) error {
		for i := range d.Entries {
			if d.Entries[i].ID == in.ID {
				d.Entries[i].Published = &a.Ref
				return nil
			}
		}
		return errors.New("certificate removed")
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, a)
}
func (m *ClientManager) maintainCertificates(ctx context.Context) {
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.refreshCertificates(ctx)
			}
		}
	}()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.runCertificateIssuance(ctx)
			}
		}
	}()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = m.syncCertificateIngress(ctx, nil, false)
			}
		}
	}()
	go func() {
		m.adoptCertificates(ctx)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.adoptCertificates(ctx)
			}
		}
	}()

	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d := m.certs.store.Snapshot()
			if d.Pending != nil && !time.Now().Before(d.Pending.Deadline) {
				_ = m.certs.store.Update(func(d *certificates.Disk) error {
					if d.Pending != nil && !time.Now().Before(d.Pending.Deadline) {
						d.Panel = d.Pending.Previous
						d.Pending = nil
					}
					return nil
				})
			}
		}
	}
}

// identity is kept separate from browser-facing certificate material.
func (m *ClientManager) certificateIdentity() ed25519.PrivateKey {
	return ed25519.PrivateKey(m.snapshot().IdentityKey)
}
