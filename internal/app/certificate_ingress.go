package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"stunturn/internal/certificates"
	"stunturn/internal/model"
	"time"
)

type managedTLSIngress struct {
	Domain   string                `json:"domain"`
	Port     int                   `json:"port"`
	Secure   bool                  `json:"secure"`
	Material certificates.Material `json:"material"`
}

func (m *ClientManager) certificateSyncError() string {
	m.certs.mu.Lock()
	defer m.certs.mu.Unlock()
	return m.certs.syncError
}
func (m *ClientManager) syncCertificateIngress(ctx context.Context, preview *certificates.Panel, check bool) error {
	if m.certs == nil {
		return nil
	}
	m.certs.syncMu.Lock()
	defer m.certs.syncMu.Unlock()
	p := m.certs.store.Snapshot().Panel
	if preview != nil {
		p = *preview
	}
	items := []managedTLSIngress{}
	var failure error
	add := func(domain, asset, usage, address string, secure bool) {
		cert, _, e := m.selectCertificate(certificates.Selection{Asset: asset, Domain: domain, Usage: usage})
		if e != nil {
			failure = e
			return
		}
		_, port, e := net.SplitHostPort(address)
		if e != nil {
			failure = e
			return
		}
		n, _ := strconv.Atoi(port)
		if n < 1024 || n > 65535 {
			failure = errors.New("invalid managed upstream port")
			return
		}
		key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if e != nil {
			failure = e
			return
		}
		var chain []byte
		for _, der := range cert.Certificate {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
		items = append(items, managedTLSIngress{domain, n, secure, certificates.Material{Certificate: string(chain), PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}})
	}
	if p.Enabled && p.Mode == "ingress443" {
		address := m.config.Listen
		if m.panelListen != "" {
			address = m.panelListen
		}
		add(p.Domain, p.Asset, "panel", address, true)
	}
	if g := m.gateway; g != nil {
		for _, r := range g.store.snapshot().Rules {
			if !r.Enabled || !r.ManagedTLS {
				continue
			}
			for _, domain := range r.Domains {
				if p.Enabled && p.Mode == "ingress443" && domain == p.Domain {
					failure = errors.New("面板域名已用于反向代理")
					continue
				}
				add(domain, r.CertificateAsset, "proxy", g.config.PublicListen, false)
			}
		}
	}
	if check && failure != nil {
		return failure
	}
	if m.config.CertificateHelper == "" {
		if len(items) > 0 {
			return errors.New("本节点未安装证书入口组件")
		}
		return nil
	}
	input := map[string]any{"scope": model.Digest(m.config.StatePath)[:48], "bindings": items}
	digest := model.Digest(input)
	if !check && digest == m.certs.syncDigest {
		m.certs.mu.Lock()
		m.certs.syncError = ""
		if failure != nil {
			m.certs.syncError = failure.Error()
		}
		m.certs.mu.Unlock()
		return failure
	}
	call, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	raw, _ := json.Marshal(input)
	action := "sync-tls"
	if check {
		action = "check-tls"
	}
	cmd := exec.CommandContext(call, "sudo", "-n", m.config.CertificateHelper, action)
	cmd.Stdin = bytes.NewReader(raw)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_, e := cmd.Output()
	if e != nil {
		failure = errors.New("证书入口应用失败：" + stderr.String())
	} else if !check {
		m.certs.syncDigest = digest
	}
	m.certs.mu.Lock()
	m.certs.syncError = ""
	if failure != nil {
		m.certs.syncError = failure.Error()
	}
	m.certs.mu.Unlock()
	return failure
}
