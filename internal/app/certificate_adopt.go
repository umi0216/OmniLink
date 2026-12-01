package app

import (
	"context"
	"encoding/json"
	"os/exec"
	"slices"
	"stunturn/internal/certificates"
	"stunturn/internal/model"
	"time"
)

// Only explicitly owned Certbot lineages are exported by the narrow helper.
func (m *ClientManager) adoptCertificates(ctx context.Context) {
	if m.config.CertificateHelper == "" || m.certificateCatalog == nil {
		return
	}
	for _, c := range m.certificateCatalog() {
		if c.OwnerID != "" && (m.plane == nil || c.OwnerID != m.plane.config.ID) {
			continue
		}
		if c.Status != "issued" && c.Status != "ready" {
			continue
		}
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		b, e := exec.CommandContext(call, "sudo", "-n", m.config.CertificateHelper, "export", c.Domain).Output()
		cancel()
		if e != nil {
			continue
		}
		var material certificates.Material
		if json.Unmarshal(b, &material) != nil {
			continue
		}
		_, info, e := material.Parse(time.Now())
		if e != nil {
			continue
		}
		slices.Sort(info.Domains)
		id := model.Digest("certbot:" + c.Domain)[:48]
		_ = m.certs.store.Update(func(d *certificates.Disk) error {
			for i, old := range d.Entries {
				if old.ID != id {
					continue
				}
				if old.Material.Certificate == material.Certificate {
					return nil
				}
				if !slices.Equal(old.Domains, info.Domains) {
					return nil
				}
				old.Material = material
				old.Generation++
				d.Entries[i] = old
				return nil
			}
			d.Entries = append(d.Entries, certificates.Entry{ID: id, Name: c.Domain, Domains: info.Domains, Source: certificates.Source{Kind: "certbot", Domain: c.Domain}, Material: material, Generation: 1})
			return nil
		})
	}
}
