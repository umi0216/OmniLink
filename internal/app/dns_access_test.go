package app

import (
	"encoding/json"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"testing"
	"time"
)

func TestDNSBindingUsesExistingAuthority(t *testing.T) {
	s, b := resourceFixture(t)
	b.Access.Mode, b.Access.Protocol = "dns", "tls"
	b.Access.DNS = &model.DNSAccess{Upstream: "8.8.8.8:443", ServerName: "resolver.example"}
	rule, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Protocol != "http" || rule.Execution.Pipeline.DomainTarget || rule.Sources != nil || rule.Execution.Pipeline.Input != model.Stream {
		t.Fatal("DNS gained capabilities beyond a target stream", rule.Execution)
	}
	if err := validateExecution(rule); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*resourceState, *model.AccessBinding){
		"revoked":      func(s *resourceState, b *model.AccessBinding) { s.Grants[0].Enabled = false },
		"port":         func(s *resourceState, b *model.AccessBinding) { b.Access.DNS.Upstream = "8.8.8.8:853" },
		"private":      func(s *resourceState, b *model.AccessBinding) { b.Access.DNS.Upstream = "127.0.0.1:443" },
		"family":       func(s *resourceState, b *model.AccessBinding) { b.Access.DNS.Upstream = "[2001:4860:4860::8888]:443" },
		"budget":       func(s *resourceState, b *model.AccessBinding) { s.Grants[0].Limits.ByPayload[model.Stream] = 0 },
		"identity":     func(s *resourceState, b *model.AccessBinding) { b.Consumer = "different" },
		"other access": func(s *resourceState, b *model.AccessBinding) { b.Access.Mode = "proxy"; b.Access.Protocol = "http" },
	} {
		t.Run(name, func(t *testing.T) {
			next := cloneResources(t, s)
			copyBinding := b
			dns := *b.Access.DNS
			copyBinding.Access.DNS = &dns
			mutate(next, &copyBinding)
			if _, err := resourceRule(next, copyBinding); err == nil {
				t.Fatal("invalid DNS access accepted")
			}
		})
	}
}

func TestDNSNetworkCaptureFollowsBindingRevisionAndLease(t *testing.T) {
	m := managerFixture(t)
	s, b := resourceFixture(t)
	m.identity.NodeID = b.Consumer
	b.Access.Mode, b.Access.Protocol = "dns", "tls"
	b.Access.DNS = &model.DNSAccess{Upstream: "8.8.8.8:443"}
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	raw, _ := json.Marshal(network.DNSSpec{Port: 19443})
	r := network.Request{KernelGuard: true, Owner: network.Owner{Network: b.Ref.Network, Node: b.Consumer, Binding: b.Ref.ID}, Revision: b.Ref.Revision, Resources: []network.Resource{{Kind: network.DNS, ID: "dns", Spec: raw}}}
	if err := m.validateNetworkBinding(r); err != nil {
		t.Fatal(err)
	}
	if _, until, err := m.prepareKernelGuard(r, true); err != nil || !until.After(time.Now()) || time.Until(until) > network.MaxGuardLease {
		t.Fatal(until, err)
	}
	for _, change := range []func(*network.Request){
		func(r *network.Request) { r.Revision = "stale" },
		func(r *network.Request) { r.Resources[0].Spec = json.RawMessage(`{"port":19444}`) },
		func(r *network.Request) { r.KernelGuard = false },
		func(r *network.Request) { r.Capture = &network.CaptureSpec{} },
	} {
		v := r
		v.Resources = append([]network.Resource(nil), r.Resources...)
		change(&v)
		if _, _, err := m.prepareKernelGuard(v, false); err == nil {
			t.Fatal("invalid DNS capture renewed")
		}
	}
	s.Grants[0].Enabled = false
	if _, _, err := m.prepareKernelGuard(r, false); err == nil {
		t.Fatal("revoked DNS authorization renewed")
	}
	s.Grants[0].Enabled = true
	m.bindings.lease.Revoke()
	if _, _, err := m.prepareKernelGuard(r, false); err == nil {
		t.Fatal("expired cache renewed DNS")
	}
}
