package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"stunturn/internal/certificates"
	"stunturn/internal/egress"
	"stunturn/internal/model"
	"stunturn/internal/transport/budget"
	"stunturn/internal/transport/packet"
)

// The application binds a local, continuously checked grant to independent
// executors. No executor reaches Raft or decides the caller's identity itself.
func (m *ClientManager) authorizedPeerService(rule PeerRule) (model.Service, error) {
	if err := m.checkKnownResourceDenial(rule); err != nil {
		return model.Service{}, err
	}
	identity := m.snapshot()
	p := m.peering
	p.mu.Lock()
	defer p.mu.Unlock()
	if identity.NodeID != rule.Provider {
		return model.Service{}, errors.New("not the service provider")
	}
	if err := p.checkGrantLocked(rule); err != nil {
		return model.Service{}, err
	}
	for _, service := range p.services {
		if service.ID != rule.Service || !service.Enabled || !m.serviceEnabled(service) {
			continue
		}
		if service.HTTP != nil && (rule.ResourceGrant == nil || rule.ServicePolicy == nil || model.Digest(service) != model.Digest(*rule.ServicePolicy)) {
			return model.Service{}, errors.New("private service policy changed")
		}
		if _, err := serviceExecution(service, rule); err != nil {
			return model.Service{}, err
		}
		return service, nil
	}
	return model.Service{}, errors.New("service revoked")
}

// Caller holds p.mu. Authority is cached locally, never fetched per packet.
func (p *peerClient) checkGrantLocked(rule PeerRule) error {
	if rule.Targets != nil && !time.Now().Before(rule.Targets.ExpiresAt) {
		return errors.New("target authorization expired")
	}
	if rule.Sources != nil && !time.Now().Before(rule.Sources.ExpiresAt) {
		return errors.New("source authorization expired")
	}
	if rule.FrameSources != nil && !time.Now().Before(rule.FrameSources.ExpiresAt) {
		return errors.New("frame source authorization expired")
	}
	if rule.FrameTargets != nil && !time.Now().Before(rule.FrameTargets.ExpiresAt) {
		return errors.New("frame target authorization expired")
	}
	current, ok := p.rules[rule.ID]
	if !ok || !current.Enabled || current.Revision != rule.Revision || current.Provider != rule.Provider || current.Consumer != rule.Consumer || current.Service != rule.Service || current.Protocol != rule.Protocol {
		return errors.New("service grant revoked or replaced")
	}
	if p.leaseMode {
		lease := p.leases[rule.ID]
		if lease == nil || !lease.Valid(time.Now()) {
			return errors.New("service grant expired")
		}
	}
	return nil
}

func executionScope(rule PeerRule) *egress.FlowScope {
	if rule.Execution == nil || rule.Execution.Pipeline == nil {
		return nil
	}
	c := rule.Execution.Pipeline
	return &egress.FlowScope{Networks: append([]string(nil), c.Networks...), Families: append([]string(nil), c.Families...), DomainTarget: c.DomainTarget}
}
func (m *ClientManager) checkFixedService(rule PeerRule, target string) error {
	service, err := m.authorizedPeerService(rule)
	if err != nil {
		return err
	}
	if (service.Protocol == "udp") != (rule.Protocol == "udp-fixed") || service.Target != target || (service.Kind != "" && service.Kind != "tcp" && service.Kind != "private-http") || (rule.ServicePolicy != nil && rule.ServicePolicy.Target != target) {
		return errors.New("fixed service target changed")
	}
	if service.HTTP != nil && service.HTTP.TLS {
		_, _, err := m.selectCertificate(certificates.Selection{Asset: service.HTTP.CertificateAsset, Domain: service.HTTP.Domain, Usage: "ingress"})
		return err
	}
	return nil
}

func (m *ClientManager) exitPolicy(rule PeerRule) *egress.Enforcer {
	pool := m.resourceBudget(rule)
	source := func() ([]model.Service, error) {
		service, err := m.authorizedPeerService(rule)
		if err != nil {
			return nil, err
		}
		policies := []model.Service{service}
		if rule.ServicePolicy != nil {
			policies = append(policies, *rule.ServicePolicy)
		}
		return policies, nil
	}
	initial, err := source()
	if err != nil {
		return &egress.Enforcer{Current: func() ([]model.Service, error) { return nil, err }, Budget: pool}
	}
	// An old, unpinned grant cannot expand an already established session either.
	ceiling := initial[0]
	ceiling.Hosts = append([]string(nil), ceiling.Hosts...)
	ceiling.Ports = append([]uint16(nil), ceiling.Ports...)
	return &egress.Enforcer{Current: func() ([]model.Service, error) {
		policies, err := source()
		if err != nil {
			return nil, err
		}
		return append(policies, ceiling), nil
	}, Budget: pool, Scope: executionScope(rule)}
}
func (m *ClientManager) serveExit(ctx context.Context, c net.Conn, rule PeerRule) {
	if rule.Protocol == "udp" {
		egress.ServeDatagramDial(ctx, c, m.exitPolicy(rule), m.dialExitTarget)
		return
	}
	egress.ServeStreamDial(ctx, c, m.exitPolicy(rule), m.dialExitTarget)
}
func (m *ClientManager) servePacketExit(ctx context.Context, c net.Conn, rule PeerRule) {
	egress.ServePackets(ctx, packet.NewStream(c), m.sourceCheck(rule), m.exitPolicy(rule), m.dialExitTarget)
}
func (m *ClientManager) dialExitTarget(ctx context.Context, network, address string) (net.Conn, error) {
	if m.exitDial != nil {
		return m.exitDial(ctx, network, address)
	}
	return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, address)
}

// Service and grant pools are provider-local and shared by all bindings. A
// binding never receives a fresh copy of the grant's permitted concurrency.
func (m *ClientManager) resourceBudget(rule PeerRule) budget.Acquirer {
	p := m.peering
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.budgets == nil {
		p.budgets = map[string]*budget.Pool{}
	}
	pool := p.budgets[rule.Service]
	if pool == nil {
		pool = egress.NewBudget()
		p.budgets[rule.Service] = pool
	}
	if rule.ResourceGrant == nil {
		return pool
	}
	key := "grant:" + model.Digest(rule.ResourceGrant.Ref)
	granted := p.budgets[key]
	if granted == nil {
		granted = budget.New(rule.ResourceGrant.Limits)
		p.budgets[key] = granted
	}
	return budget.Group{pool, granted}
}

// Source checks are mandatory and remain active for every request/reply. The
// compiled source policy comes from authenticated authority, never NIC addresses.
func (m *ClientManager) sourceCheck(rule PeerRule) func(netip.Addr) error {
	var sources model.SourceSet
	var compileErr error
	if rule.Sources == nil {
		compileErr = errors.New("packet source authorization required")
	} else {
		sources, compileErr = model.ParseSourceSet(rule.Sources.Prefixes)
	}
	return func(source netip.Addr) error {
		if compileErr != nil {
			return compileErr
		}
		if !time.Now().Before(rule.Sources.ExpiresAt) || !sources.Allows(source) {
			return errors.New("source outside current authorization")
		}
		m.peering.mu.Lock()
		defer m.peering.mu.Unlock()
		return m.peering.checkGrantLocked(rule)
	}
}
