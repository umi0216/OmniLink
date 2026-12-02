package app

import (
	"context"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"testing"
	"time"
)

func twoDomainFixture(t *testing.T) (*ClientManager, *resourceState, []meshConfig, []model.AccessBinding) {
	t.Helper()
	s, a := nativeFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	blue, bind := nativeFixture(t, s.Network)
	for i := range blue.Addresses {
		blue.Addresses[i].RoutingDomain = "blue"
	}
	blue.Addresses[0].Owner = "provider-blue"
	local := blue.Services[0].Local
	local.ID = "mesh-blue"
	local.Network.Targets.RoutingDomain = "blue"
	def, err := publishedDefinition(s.Network, "provider-blue", local)
	if err != nil {
		t.Fatal(err)
	}
	blue.Services = []publishedService{{Definition: def, Local: local}}
	source := *blue.Grants[0].Sources
	source.RoutingDomain = "blue"
	grant, err := createResourceGrant(blue, grantRequest{ID: security.RandomID(), Service: def.Ref, Consumer: "consumer", Sources: &source})
	if err != nil {
		t.Fatal(err)
	}
	blue.Grants = []model.AccessGrant{grant}
	bind.Grant = grant.Ref
	s.Addresses = append(s.Addresses, blue.Addresses...)
	s.Services = append(s.Services, blue.Services...)
	s.Grants = append(s.Grants, grant)
	if err = s.validate(); err != nil {
		t.Fatal(err)
	}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	configs := []meshConfig{}
	for i, g := range s.Grants {
		c := meshConfig{Enabled: true, AutoConnect: true, Network: s.Network, Ownership: *g.Sources, Addresses: g.Sources.Prefixes, Interface: []string{"ol-red", "ol-blue"}[i], Table: 24000 + i, Path: "https", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}}
		configs = append(configs, c)
	}
	m.native.Config = configs[0]
	m.meshDomains = map[string]*nativeMesh{meshDomainKey(s.Network, "blue"): {Config: configs[1]}}
	return m, s, configs, []model.AccessBinding{a, bind}
}
func TestMeshDomainRuntimeDoesNotChooseByAddress(t *testing.T) {
	m, s, c, bindings := twoDomainFixture(t)
	var rules []PeerRule
	for i, b := range bindings {
		p, err := resourceRule(s, b)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, p)
		n, err := m.meshRuntimeFor(p)
		if err != nil || n.config().Ownership.RoutingDomain != c[i].Ownership.RoutingDomain {
			t.Fatal("wrong runtime", i, err)
		}
		m.peering.rules[p.ID] = p
	}
	// Both domains intentionally use the same local and remote IP addresses.
	if model.Digest(rules[0].Targets.Prefixes) != model.Digest(rules[1].Targets.Prefixes) {
		t.Fatal("fixture must overlap")
	}
	altered := rules[1]
	sources := *altered.Sources
	sources.RoutingDomain = "mesh"
	altered.Sources = &sources
	if _, err := m.meshRuntimeFor(altered); err == nil {
		t.Fatal("cross-domain rule accepted")
	}
	m.meshDomains[meshDomainKey(s.Network, "mesh")] = &nativeMesh{Config: c[0]}
	if _, err := m.meshRuntimeFor(rules[0]); err == nil {
		t.Fatal("ambiguous domain selected")
	}
	delete(m.meshDomains, meshDomainKey(s.Network, "mesh"))
	delete(m.meshDomains, meshDomainKey(s.Network, "blue"))
	if _, err := m.meshRuntimeFor(rules[1]); err == nil {
		t.Fatal("missing domain fell back to same IP in default")
	}
	view := map[string]any{"config": c[0], "state": "ready"}
	m.meshSessionState(view)
	if view["sessions"].(meshSessions).Expected != 1 {
		t.Fatal("other domain counted in readiness")
	}
}
func TestMeshDomainBindingsDNSAndPublicationAreScoped(t *testing.T) {
	m, s, configs, _ := twoDomainFixture(t)
	for _, c := range configs {
		if err := m.meshBindings(c); err != nil {
			t.Fatal(err)
		}
	}
	if len(m.bindings.disk.Bindings) != 2 {
		t.Fatal("other domain binding removed")
	}
	before := model.Digest(m.bindings.disk.Bindings)
	for _, c := range configs {
		if err := m.meshBindings(c); err != nil {
			t.Fatal(err)
		}
		if before != model.Digest(m.bindings.disk.Bindings) {
			t.Fatal("independent reconciliation rewrote binding order")
		}
	}
	// Independent reconcilers must not reorder or recreate another domain.
	if len(m.bindings.disk.Bindings) != 2 || before != model.Digest(m.bindings.disk.Bindings) {
		t.Fatal("domain reconciliation churn")
	}
	first, second := m.meshNamesFor(configs[0]), m.meshNamesFor(configs[1])
	if len(first) != 1 || len(second) != 1 {
		t.Fatal("DNS domain missing")
	}
	for name := range first {
		if _, ok := second[name]; ok {
			t.Fatal("DNS name leaked across domains")
		}
	}
	m.peering.services = []model.Service{m.meshService(configs[0]), m.meshService(configs[1])}
	stopped := configs[0]
	stopped.Enabled = false
	m.native.Config = stopped
	if err := m.meshPublication(context.Background(), stopped); err != nil {
		t.Fatal(err)
	}
	if m.peering.services[0].Enabled || !m.peering.services[1].Enabled {
		t.Fatal("stopping one domain unpublished another")
	}
	if err := m.meshBindings(stopped); err != nil {
		t.Fatal(err)
	}
	if len(m.bindings.disk.Bindings) != 1 || bindingRoutingDomain(s, m.bindings.disk.Bindings[0]) != "blue" {
		t.Fatal("stopping one domain removed another binding")
	}
	if len(m.meshNamesFor(stopped)) != 0 || len(m.meshNamesFor(configs[1])) != 1 {
		t.Fatal("DNS scope after stop")
	}
}

func TestUnconfiguredDefaultPreservesConfiguredMeshDomain(t *testing.T) {
	m, _, configs, _ := twoDomainFixture(t)
	if err := m.meshBindings(configs[1]); err != nil {
		t.Fatal(err)
	}
	m.native.Config = meshConfig{}
	if err := m.meshBindings(meshConfig{}); err != nil {
		t.Fatal(err)
	}
	if len(m.bindings.disk.Bindings) != 1 {
		t.Fatal("empty default removed a configured domain")
	}
}
