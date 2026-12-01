package app

import (
	"crypto/tls"
	"net/http"
	"stunturn/internal/certificates"
	"time"

	"stunturn/internal/ingress"
)

type NodeIngress = ingress.Rule
type IngressBackend = ingress.Backend

func newIngressManager(m *ClientManager) (*ingress.Manager, error) {
	return ingress.New(ingress.Config{CertificateFor: func(domain, asset string) (*tls.Certificate, error) {
		c, _, e := m.selectCertificate(certificates.Selection{Asset: asset, Domain: domain, Usage: "ingress"})
		return c, e
	}, StateFile: m.config.StatePath + ".ingresses.json", Certificate: m.config.Certificate, PrivateKey: m.config.PrivateKey, Enabled: m.capabilities().Ingress, Resolve: m.ingressTarget})
}
func (m *ClientManager) ingressAPI(w http.ResponseWriter, r *http.Request) {
	m.ingresses.ServeHTTP(w, r)
}
func (m *ClientManager) ingressTarget(b IngressBackend) (string, bool) {
	if b.Target != "" {
		return b.Target, m.publicTargetAllowed(b.Target)
	}
	if b.LocalService != "" {
		for _, s := range m.peerReport().Services {
			if s.ID == b.LocalService && s.Enabled && (s.Kind == "" || s.Kind == "tcp") {
				return s.Target, m.publicTargetAllowed(s.Target)
			}
		}
		return "", false
	}
	nodeID := m.snapshot().NodeID
	m.peering.mu.Lock()
	defer m.peering.mu.Unlock()
	rule, ok := m.peering.rules[b.Peer]
	if m.peering.leaseMode {
		lease := m.peering.leases[b.Peer]
		if lease == nil || !lease.Valid(time.Now()) || m.peering.statuses[b.Peer].State != "ready" {
			return "", false
		}
	}
	if !ok || !rule.Enabled || (rule.Protocol != "" && rule.Protocol != "tcp") || rule.Consumer != nodeID || rule.ServicePolicy != nil && rule.ServicePolicy.HTTP != nil {
		return "", false
	}
	return rule.Listen, true
}
