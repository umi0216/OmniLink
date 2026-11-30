package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/routing"
	"stunturn/internal/security"
)

func domainFixture(t *testing.T) (*ClientManager, *resourceState, PeerRule, model.AccessBinding, network.Request) {
	m, state, request := guardFixture(t)
	target := m.bindings.disk.Bindings[0]
	b := target
	b.Ref.ID = security.RandomID()
	b.Ref.Revision = security.RandomID()
	b.Name = "DNS"
	b.Access = model.AccessSpec{Mode: "dns", Protocol: "tls", Listen: "127.0.0.1:19553", Networks: []string{"tcp"}, Families: []string{"ipv4"}, DNS: &model.DNSAccess{Upstream: "8.8.8.8:443", Routes: []model.DomainSelector{{Pattern: "app.example", Binding: target.Ref}}}}
	m.bindings.disk.Bindings = append(m.bindings.disk.Bindings, b)
	m.bindings.disk.Consumer = b.Consumer
	m.bindings.disk.Network = b.Ref.Network
	rule, err := resourceRule(state, b)
	if err != nil {
		t.Fatal(err)
	}
	m.peering.rules[rule.ID] = rule
	return m, state, rule, target, request
}

func TestDomainBindingPreviewAndExactTargetRevision(t *testing.T) {
	m, _, parent, _, _ := domainFixture(t)
	b := m.bindings.disk.Bindings[1]
	auth := clientLogin(t, m)
	before := model.Digest(m.bindings.disk)
	in := bindingRequest{Binding: b, Expected: b.Ref.Revision}
	if r := call(m.Handler(), "POST", "/api/bindings/plan", in, auth); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if model.Digest(m.bindings.disk) != before {
		t.Fatal("preview mutated bindings")
	}
	in.Expected = "stale"
	if r := call(m.Handler(), "POST", "/api/bindings/plan", in, auth); r.Code != 409 {
		t.Fatal("stale edit admitted", r.Code)
	}
	in.Expected = b.Ref.Revision
	in.Binding.Access.DNS.Routes[0].Binding.Revision = "stale"
	if r := call(m.Handler(), "POST", "/api/bindings/plan", in, auth); r.Code != 409 {
		t.Fatal("stale exit admitted", r.Code)
	}
	if _, err := m.currentDomainBinding(parent, in.Binding.Access.DNS.Routes[0].Binding); err == nil {
		t.Fatal("stale runtime target admitted")
	}
}

func TestDomainAdmissionUsesConfirmedHelperAndCurrentAuthority(t *testing.T) {
	m, state, parent, target, request := domainFixture(t)
	request.Selection = &network.SelectionSpec{Priority: 20700, Capacity: 4}
	prepared, _, err := m.prepareKernelGuard(request, true)
	if err != nil {
		t.Fatal(err)
	}
	status := network.Status{Owner: request.Owner, AppliedRevision: request.Revision, Owned: prepared.Resources, Selection: request.Selection, Transaction: "test", Phase: "confirmed"}
	dir, err := os.MkdirTemp("", "domain-helper-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	m.config.NetworkSocket = filepath.Join(dir, "s")
	listener, err := net.Listen("unix", m.config.NetworkSocket)
	if err != nil {
		t.Fatal(err)
	}
	var mode, selected atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			v := status
			if mode.Load() == 1 {
				v.AppliedRevision = "old"
			}
			json.NewEncoder(w).Encode(map[string]any{"transactions": []network.Status{v}})
		case "/lease":
			var lease network.GuardLease
			json.NewDecoder(r.Body).Decode(&lease)
			if lease.Until.IsZero() || time.Until(lease.Until) > network.MaxGuardLease {
				t.Error("bad target lease")
			}
			w.Write([]byte(`{"ok":true}`))
		case "/select":
			var req network.SelectRequest
			json.NewDecoder(r.Body).Decode(&req)
			selected.Add(1)
			if req.Owner != status.Owner || req.Transaction != status.Transaction || len(req.Addresses) != 1 || req.Addresses[0].Address != "8.8.8.8" {
				t.Error("unexpected target selection", req)
			}
			if mode.Load() == 2 {
				m.bindings.mu.Lock()
				state.Grants[0].Enabled = false
				m.bindings.mu.Unlock()
			}
			if mode.Load() == 3 {
				req.Addresses[0].Until = time.Now()
			}
			json.NewEncoder(w).Encode(req.Addresses)
		default:
			t.Error("unexpected helper action", r.URL.Path)
			http.NotFound(w, r)
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	admit := func() error {
		return m.admitDomainAddresses(context.Background(), parent, target.Ref, []routing.ResolvedAddress{{Address: netip.MustParseAddr("8.8.8.8"), Until: time.Now().Add(time.Minute)}})
	}
	if err = admit(); err != nil {
		t.Fatal(err)
	}
	mode.Store(1)
	if err = admit(); err == nil || selected.Load() != 1 {
		t.Fatal("stale helper transaction admitted", err)
	}
	mode.Store(3)
	if err = admit(); err == nil {
		t.Fatal("truncated helper lifetime accepted")
	}
	mode.Store(2)
	if err = admit(); err == nil {
		t.Fatal("revocation during admission ignored")
	}
	state.Grants[0].Enabled = true
	mode.Store(0)
	m.bindings.lease.Revoke()
	count := selected.Load()
	if err = admit(); err == nil || selected.Load() != count {
		t.Fatal("expired authority reached selector", err)
	}
}
