package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"time"

	"stunturn/internal/certificates"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
)

type certificatePayload struct {
	Asset      model.ResourceRef     `json:"asset"`
	Generation uint64                `json:"generation"`
	Material   certificates.Material `json:"material"`
	Pending    bool                  `json:"pending"`
}

func (g *Gateway) relayCertificate(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("unknown node"))
		return
	}
	var in certificates.Request
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	if in.Consumer != node.ID {
		httpx.Error(w, 403, errors.New("consumer mismatch"))
		return
	}
	v := g.store.snapshot().Resources
	grant, ok := v.tlsGrant(in.Grant.ID)
	a, found := v.tlsAsset(grant.Asset.ID)
	if !ok || !found || a.Owner != r.PathValue("owner") || in.Verify(grant, a, time.Now()) != nil {
		httpx.Error(w, 403, errors.New("certificate authorization rejected"))
		return
	}
	raw, _ := json.Marshal(in)
	if g.local != nil && g.local.snapshot().NodeID == a.Owner {
		rr := r.Clone(r.Context())
		rr.Body = io.NopCloser(bytes.NewReader(raw))
		g.local.certificateTransfer(w, rr)
		return
	}
	p, ok := g.nodePolicies()[a.Owner]
	if !ok {
		httpx.Error(w, 404, errors.New("owner missing"))
		return
	}
	u, e := nodeURL(p)
	if e != nil {
		httpx.Error(w, 502, e)
		return
	}
	u.Path = "/managed/certificate-transfer"
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(raw))
	req.Header.Set(tunnelTokenHeader, p.Token)
	req.Header.Set("Content-Type", "application/json")
	res, e := (&http.Client{Transport: g.nodeTransport(a.Owner, p)}).Do(req)
	if e != nil {
		httpx.Error(w, 502, errors.New("certificate owner offline"))
		return
	}
	defer res.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(res.Body, 512<<10))
}
func (m *ClientManager) certificateTransfer(w http.ResponseWriter, r *http.Request) {
	var in certificates.Request
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	v := m.certificateView()
	g, ok := v.tlsGrant(in.Grant.ID)
	a, found := v.tlsAsset(g.Asset.ID)
	if !ok || !found || a.Owner != m.snapshot().NodeID || in.Verify(g, a, time.Now()) != nil {
		httpx.Error(w, 403, errors.New("certificate authorization rejected"))
		return
	}
	entry, ok := m.certs.store.Entry(a.Ref.ID)
	if !ok || entry.Published == nil || *entry.Published != a.Ref {
		httpx.Error(w, 404, errors.New("owner material missing"))
		return
	}
	payload := certificatePayload{Asset: a.Ref, Generation: entry.Generation}
	if a.Kind == "bundle" {
		_, info, e := entry.Material.Parse(time.Now())
		if e != nil || len(info.Domains) != len(a.Domains) || (!certificates.Within(a.Domains, info.Domains) || !certificates.Within(info.Domains, a.Domains)) {
			httpx.Error(w, 409, errors.New("owner certificate invalid"))
			return
		}
		payload.Material = entry.Material
	} else {
		id := model.Digest(struct {
			Grant model.ResourceRef
			CSR   string
		}{g.Ref, in.CSR})
		var job certificates.Issuance
		for _, j := range m.certs.store.Snapshot().Issuances {
			if j.ID == id {
				job = j
			}
		}
		if job.ID == "" {
			job = certificates.Issuance{ID: id, Asset: a.Ref, Grant: g.Ref, Consumer: in.Consumer, Usage: in.Usage, Domain: in.Domain, CSR: in.CSR}
			e := m.certs.store.Update(func(d *certificates.Disk) error {
				for _, j := range d.Issuances {
					if j.ID == id {
						return nil
					}
				}
				d.Issuances = append(d.Issuances, job)
				return nil
			})
			if e != nil {
				httpx.Error(w, 409, e)
				return
			}
		}
		payload.Material.Certificate = job.Certificate
		payload.Pending = job.Certificate == ""
		if job.Error != "" {
			httpx.Error(w, 409, errors.New(job.Error))
			return
		}
	}
	if in.Verify(g, a, time.Now()) != nil || m.certificateView() == nil {
		httpx.Error(w, 403, errors.New("authorization expired"))
		return
	}
	raw, _ := json.Marshal(payload)
	env, e := certificates.Seal(in, raw, m.certificateIdentity())
	if e != nil {
		httpx.Error(w, 500, errors.New("encryption failed"))
		return
	}
	httpx.Reply(w, 200, env)
}
func (m *ClientManager) receiveCertificateAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Grant     model.ResourceRef      `json:"grant"`
		Selection certificates.Selection `json:"selection"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	v := m.certificateView()
	g, ok := v.tlsGrant(in.Grant.ID)
	a, found := v.tlsAsset(g.Asset.ID)
	if !ok || !found || g.Ref != in.Grant || !g.Allows(a, m.snapshot().NodeID, in.Selection.Usage, in.Selection.Domain, time.Now()) {
		httpx.Error(w, 403, errors.New("certificate authorization rejected"))
		return
	}
	in.Selection.Asset = a.Ref.ID
	e := m.certs.store.Update(func(d *certificates.Disk) error {
		for _, x := range d.Received {
			if x.Grant == g.Ref && x.Selection == in.Selection {
				return nil
			}
		}
		d.Received = append(d.Received, certificates.Received{Asset: a.Ref, Grant: g.Ref, Selection: in.Selection})
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 202, map[string]bool{"pending": true})
}
func (m *ClientManager) refreshCertificates(ctx context.Context) {
	d := m.certs.store.Snapshot()
	for _, item := range d.Received {
		if ctx.Err() != nil {
			return
		}
		if !m.certificateAllowed(item.Selection, item.Asset, item.Grant) || time.Now().Before(item.NextAttempt) {
			continue
		}
		_, info, _ := item.Material.Parse(time.Now())
		v := m.certificateView()
		a, ok := v.tlsAsset(item.Asset.ID)
		if !ok {
			continue
		}
		if a.Kind == "issuer" && info.ExpiresAt.After(time.Now().Add(30*24*time.Hour)) {
			continue
		}
		if a.Kind == "issuer" && item.CSR == "" {
			csr, key, e := certificates.NewCSR([]string{item.Selection.Domain})
			if e != nil {
				continue
			}
			item.CSR = csr
			item.CSRKey = key
			// Persist the private key before sending the CSR, preserving retry identity.
			if e = m.saveReceived(item); e != nil {
				continue
			}
		}
		req := certificates.Request{Grant: item.Grant, Consumer: m.snapshot().NodeID, Domain: item.Selection.Domain, Usage: item.Selection.Usage, CSR: item.CSR}
		key, e := req.Sign(m.certificateIdentity())
		if e != nil {
			continue
		}
		requestCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		b, e := m.resourceRequest(requestCtx, "POST", "/node-api/certificates/transfer/"+a.Owner, req)
		cancel()
		item.NextAttempt = time.Now().Add(time.Minute)
		if e == nil {
			var env certificates.Envelope
			var payload certificatePayload
			e = json.Unmarshal(b, &env)
			if e == nil {
				b, e = certificates.Open(req, key, env, a.OwnerKey)
			}
			if e == nil {
				e = json.Unmarshal(b, &payload)
			}
			if e == nil && payload.Asset != a.Ref {
				e = errors.New("certificate asset mismatch")
			}
			if e == nil && !payload.Pending {
				if a.Kind == "issuer" {
					payload.Material.PrivateKey = item.CSRKey
				}
				_, next, err := payload.Material.Parse(time.Now())
				e = err
				if e == nil && (!certificates.Within(next.Domains, []string{item.Selection.Domain}) || !certificates.Within(a.Domains, next.Domains) || a.Kind == "bundle" && (len(next.Domains) != len(a.Domains) || !certificates.Within(next.Domains, a.Domains)) || a.Kind == "issuer" && (len(next.Domains) != 1 || next.Domains[0] != item.Selection.Domain)) {
					e = errors.New("certificate names exceed authorization")
				}
				if e == nil && a.Kind == "bundle" && (payload.Generation < item.Generation || payload.Generation == item.Generation && info.Version != "" && next.Version != info.Version) {
					e = errors.New("certificate rollback rejected")
				}
				if e == nil {
					item.Material = payload.Material
					item.Generation = payload.Generation
					item.Error = ""
					if a.Kind == "issuer" {
						item.CSR = ""
						item.CSRKey = ""
					}
				}
			} else if e == nil {
				item.NextAttempt = time.Now().Add(10 * time.Second)
			}
		}
		if e != nil {
			item.Error = e.Error()
		}
		_ = m.saveReceived(item)
	}
}
func (m *ClientManager) saveReceived(item certificates.Received) error {
	return m.certs.store.Update(func(d *certificates.Disk) error {
		for i, x := range d.Received {
			if x.Asset == item.Asset && x.Grant == item.Grant && x.Selection == item.Selection {
				d.Received[i] = item
				return nil
			}
		}
		return errors.New("certificate binding removed")
	})
}
func (m *ClientManager) runCertificateIssuance(ctx context.Context) {
	if m.config.CertificateHelper == "" && m.issueCSR == nil {
		return
	}
	for _, job := range m.certs.store.Snapshot().Issuances {
		if job.Certificate != "" || time.Now().Before(job.NextAttempt) {
			continue
		}
		v := m.certificateView()
		a, ok := v.tlsAsset(job.Asset.ID)
		g, found := v.tlsGrant(job.Grant.ID)
		if !ok || !found || a.Ref != job.Asset || g.Ref != job.Grant || a.Owner != m.snapshot().NodeID || !g.Allows(a, job.Consumer, job.Usage, job.Domain, time.Now()) {
			continue
		}
		entry, ok := m.certs.store.Entry(a.Ref.ID)
		if !ok {
			continue
		}
		job.NextAttempt = time.Now().Add(time.Hour)
		_ = m.certs.store.Update(func(d *certificates.Disk) error {
			for i, j := range d.Issuances {
				if j.ID == job.ID {
					d.Issuances[i] = job
				}
			}
			return nil
		})
		issuer := m.issueCSR
		if issuer == nil {
			issuer = m.issueCSRWithHelper
		}
		cert, e := issuer(ctx, entry.Source, job.Domain, job.CSR)
		if e != nil {
			job.Error = "签发失败：检查 DNS 凭据与证书服务日志"
		} else if cert == "" {
			job.Error = "签发返回无效"
		} else {
			job.Certificate = cert
			job.Error = ""
		}

		_ = m.certs.store.Update(func(d *certificates.Disk) error {
			for i, j := range d.Issuances {
				if j.ID == job.ID {
					d.Issuances[i] = job
				}
			}
			return nil
		})
		return // One issuance at a time; no Certbot lock contention.
	}
}

func (m *ClientManager) issueCSRWithHelper(ctx context.Context, source certificates.Source, domain, csr string) (string, error) {
	input, _ := json.Marshal(map[string]string{"csr": csr, "domain": domain, "zone": source.Zone, "email": source.Email})
	call, cancel := context.WithTimeout(ctx, 650*time.Second)
	defer cancel()
	cmd := exec.CommandContext(call, "sudo", "-n", m.config.CertificateHelper, "issue-csr")
	cmd.Stdin = bytes.NewReader(input)
	out, e := cmd.Output()
	if e != nil {
		return "", e
	}
	var res struct {
		Certificate string `json:"certificate"`
	}
	e = json.Unmarshal(out, &res)
	return res.Certificate, e
}
