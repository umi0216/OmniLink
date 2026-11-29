package app

import (
	"encoding/json"
	"net/netip"
	"stunturn/internal/authorization"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"testing"
	"time"
)

func TestRuntimeResourcePolicyUsesCurrentGrantAndDeclaration(t *testing.T) {
	m := managerFixture(t)
	m.identity.NodeID = "A"
	s := model.Service{ID: "s", Name: "exit", Kind: "exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443}}
	rule := PeerRule{ID: "g", Revision: "1", Provider: "A", Consumer: "B", Service: "s", Protocol: "http", Enabled: true, ServicePolicy: &s}
	m.peering.services = []TCPService{s}
	m.peering.rules[rule.ID] = rule
	lease := &authorization.Lease{}
	now := time.Now()
	if err := lease.Confirm(1, now, now.Add(time.Minute), now, time.Minute); err != nil {
		t.Fatal(err)
	}
	m.peering.leaseMode = true
	m.peering.leases[rule.ID] = lease
	p := m.exitPolicy(rule)
	if err := p.Check("tcp", "8.8.8.8:443", netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	broader := s
	broader.Ports = []uint16{80, 443}
	m.peering.mu.Lock()
	m.peering.services = []TCPService{broader}
	m.peering.mu.Unlock()
	if p.Check("tcp", "8.8.8.8:80", netip.Addr{}) == nil {
		t.Fatal("provider expanded grant")
	}
	lease.Revoke()
	if p.Check("tcp", "8.8.8.8:443", netip.Addr{}) == nil {
		t.Fatal("expired authorization accepted")
	}
	// Absence of Raft/Leader checks is intentional: the local, valid lease is
	// the data-plane credential; control fault coverage lives in authority_fault_test.
	if err := lease.Confirm(1, now, now.Add(time.Minute), now, time.Minute); err != nil {
		t.Fatal(err)
	}
	replaced := rule
	replaced.Revision = "2"
	m.peering.rules[rule.ID] = replaced
	if p.Check("tcp", "8.8.8.8:443", netip.Addr{}) == nil {
		t.Fatal("replaced grant accepted")
	}
	m.peering.rules[rule.ID] = rule
	disabled := s
	disabled.Enabled = false
	m.peering.services = []TCPService{disabled}
	if p.Check("tcp", "8.8.8.8:443", netip.Addr{}) == nil {
		t.Fatal("disabled service accepted")
	}
	m.peering.services = []TCPService{s}
	m.peering.mu.Lock()
	delete(m.peering.rules, rule.ID)
	m.peering.mu.Unlock()
	if p.Check("tcp", "8.8.8.8:443", netip.Addr{}) == nil {
		t.Fatal("removed grant accepted")
	}
}
func TestExecutionPlanRejectsChangedEncoding(t *testing.T) {
	s, b := resourceFixture(t)
	testGrantSources(s, &s.Grants[0], "10.40.0.0/24")
	b.Access = model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: b.Access.Listen, Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{connectivity.PacketTCPAdapter}}
	rule, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	p := rule.Execution
	if err := validateExecution(rule); err != nil {
		t.Fatal(err)
	}
	before := executionDigest("n", rule)
	rule.Revision = "new"
	if executionDigest("n", rule) == before {
		t.Fatal("revision not bound")
	}
	p.Pipeline.Support = connectivity.Native
	p.Support = connectivity.Native
	if validateExecution(rule) == nil {
		t.Fatal("adapted packet path claimed native")
	}
}
func TestFixedServiceGuardRejectsChangedTarget(t *testing.T) {
	m := managerFixture(t)
	m.identity.NodeID = "A"
	s := model.Service{ID: "s", Name: "fixed", Enabled: true, Target: "127.0.0.1:80"}
	rule := PeerRule{ID: "g", Revision: "1", Provider: "A", Consumer: "B", Service: "s", Enabled: true, ServicePolicy: &s}
	m.peering.rules[rule.ID] = rule
	m.peering.services = []TCPService{s}
	if m.checkFixedService(rule, s.Target) != nil {
		t.Fatal("fixed service denied")
	}
	changed := s
	changed.Target = "127.0.0.1:81"
	m.peering.services = []TCPService{changed}
	if m.checkFixedService(rule, changed.Target) == nil {
		t.Fatal("fixed grant became mutable target")
	}
}

func TestGrantNegotiatesOffersAndIgnoresClientCeilings(t *testing.T) {
	g, _ := enrollmentFixture(t)
	g.config.ResourceContracts = true
	if err := g.store.update(func(d *DiskState) error {
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "A"}, EnrolledNode{ID: "B"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s := TCPService{ID: "s", Kind: "exit", Name: "test", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443}}
	_, cap, _ := connectivity.LegacyCapability("http")
	g.peering.catalog["A"] = peerReport{Services: []TCPService{s}, Features: []string{"application-exit-v1", executionFeature}, ExecutionCapabilities: []connectivity.ExecutionCapability{cap}}
	g.peering.catalog["B"] = peerReport{Features: []string{"application-exit-v1", executionFeature}, ExecutionCapabilities: []connectivity.ExecutionCapability{cap}}
	g.peering.seen["A"] = time.Now()
	malicious := s
	malicious.Ports = []uint16{80, 443}
	rule := PeerRule{Name: "test", Provider: "A", Consumer: "B", Service: "s", Listen: "127.0.0.1:18080", Mode: "https", Protocol: "http", Enabled: true, ServicePolicy: &malicious}
	cookie, csrf := login(t, g)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	rec := call(g.ConsoleHandler(), "POST", "/api/peers", rule, headers)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var saved PeerRule
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Execution == nil || saved.Execution.Support != connectivity.Native || len(saved.ServicePolicy.Ports) != 1 || saved.ServicePolicy.Ports[0] != 443 {
		t.Fatal("client widened grant or negotiation omitted")
	}
	projection, err := projectPeer("n", saved, s)
	if err != nil {
		t.Fatal(err)
	}
	if err = model.ValidateResourceLinks(projection.Service, projection.Grant, projection.Binding); err != nil {
		t.Fatal(err)
	}
	report := g.peering.catalog["B"]
	report.ExecutionCapabilities = nil
	g.peering.catalog["B"] = report
	if r := call(g.ConsoleHandler(), "POST", "/api/peers", rule, headers); r.Code != 409 {
		t.Fatal("claimed new feature silently fell back", r.Code)
	}
	g.config.ResourceContracts = false
	saved.Enabled = false
	if r := call(g.ConsoleHandler(), "PUT", "/api/peers/"+saved.ID, saved, headers); r.Code == 200 {
		t.Fatal("disabled rollout gate erased stored policy")
	}
	if current, ok := g.peerRule(saved.ID); !ok || current.ServicePolicy == nil || current.Execution == nil {
		t.Fatal("failed edit changed protected grant")
	}
}

func TestResourceContractRolloutGate(t *testing.T) {
	g := newTestGateway(t)
	s := TCPService{ID: "s", Name: "port", Target: "127.0.0.1:8080", Enabled: true}
	g.peering.catalog["A"] = peerReport{Services: []TCPService{s}}
	p := PeerRule{Provider: "A", Consumer: "B", Service: "s", Enabled: true}
	if err := g.bindExecution(&p); err != nil || p.Execution != nil || p.ServicePolicy != nil {
		t.Fatal("default rollout wrote new state", err)
	}
	g.config.ResourceContracts = true
	if err := g.bindExecution(&p); err == nil {
		t.Fatal("new policy silently downgraded to legacy node")
	}
}

func TestAccessExecutionBindsLocalSpecAndPreservesLegacyDigest(t *testing.T) {
	state, binding := resourceFixture(t)
	testGrantSources(state, &state.Grants[0], "10.40.0.0/24")
	a := model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: binding.Access.Listen, Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{connectivity.PacketTCPAdapter}}
	binding.Access = a
	p, err := resourceRule(state, binding)
	if err != nil {
		t.Fatal(err)
	}
	p.Access = &a

	if err := validateExecution(p); err != nil {
		t.Fatal(err)
	}
	oldDigest := executionDigest("n", p)
	a.Networks = []string{"tcp", "udp"}
	if validateExecution(p) == nil || executionDigest("n", p) == oldDigest {
		t.Fatal("changed access spec not bound")
	}
	p.Access = nil
	p.ResourceGrant = nil
	p.Binding = nil
	p.Sources = nil
	p.Execution = nil
	if validateExecution(p) != nil {
		t.Fatal("legacy rule rejected")
	}
	p.Execution = new(connectivity.CapabilityPlan)
	*p.Execution = connectivity.PlanLegacy("http")
	legacyDigest := model.Digest(struct {
		Plan   string
		Policy *model.Service
	}{connectivity.PlanDigest("n", p.ID, p.Revision, p.Provider, p.Consumer, *p.Execution), p.ServicePolicy})
	if executionDigest("n", p) != legacyDigest {
		t.Fatal("v1 signaling changed without opting in")
	}
}

func TestLegacyEditCannotEraseStructuredAccess(t *testing.T) {
	g, _ := enrollmentFixture(t)
	g.config.ResourceContracts = true
	a := model.AccessSpec{Mode: "proxy", Protocol: "http", Listen: "127.0.0.1:18080", Networks: []string{"tcp"}, Families: []string{"ipv4"}}
	s := model.Service{ID: "s", Kind: "exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443}}
	d, _ := model.NormalizeLegacyService("n", "A", s)
	wire, plan, err := connectivity.PlanAccess(d, a)
	if err != nil {
		t.Fatal(err)
	}
	rule := PeerRule{ID: "g", Name: "test", Provider: "A", Consumer: "B", Service: "s", Protocol: wire, Mode: "https", Listen: a.Listen, Access: &a, ServicePolicy: &s, Execution: &plan, Enabled: true}
	if err := g.store.update(func(d *DiskState) error {
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "A"}, EnrolledNode{ID: "B"})
		d.PeerRules = append(d.PeerRules, rule)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rule.Access = nil
	rule.Execution = nil
	rule.ServicePolicy = nil
	rule.Enabled = false
	cookie, csrf := login(t, g)
	rec := call(g.ConsoleHandler(), "PUT", "/api/peers/g", rule, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if rec.Code != 400 {
		t.Fatal("legacy rewrite accepted", rec.Code, rec.Body.String())
	}
	saved, ok := g.peerRule("g")
	if !ok || saved.Access == nil || !saved.Enabled {
		t.Fatal("rejected write mutated access")
	}
}
