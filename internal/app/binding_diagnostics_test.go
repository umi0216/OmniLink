package app

import (
	"encoding/json"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"testing"
	"time"
)

func TestBindingDiagnosticsNeverMistakeCachedReadinessForCurrentAccess(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name, code string
		change     func(*resourceState, *model.AccessBinding, *PeerRule, *PeerStatus, *bool)
	}{
		{"healthy", "ready", nil},
		{"revoked despite healthy socket", "grant_revoked", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			s.Grants[0].Enabled = false
		}},
		{"service withdrawn", "service_unavailable", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			s.Services[0].Revoked = true
		}},
		{"expired despite healthy observation", "authorization_expired", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) { *v = false }},
		{"local stop without authority", "stopped", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			b.Enabled = false
			*v = false
		}},
		{"identity changed", "identity_changed", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			b.Consumer = "other"
		}},
		{"grant missing", "grant_missing", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) { s.Grants = nil }},
		{"scope rejected", "access_rejected", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			b.Access.Networks = []string{"udp"}
		}},
		{"new local revision", "awaiting_assignment", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			b.Ref.Revision = security.RandomID()
		}},
		{"old runtime revision", "awaiting_status", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			p.Revision = "old"
		}},
		{"stale ready", "status_stale", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			p.Updated = now.Add(-16 * time.Second)
		}},
		{"future observation", "status_stale", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			p.Updated = now.Add(time.Minute)
		}},
		{"retrying", "retrying", func(s *resourceState, b *model.AccessBinding, r *PeerRule, p *PeerStatus, v *bool) {
			p.State = "retrying"
			p.Error = "listener occupied"
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, b := resourceFixture(t)
			r, err := resourceRule(s, b)
			if err != nil {
				t.Fatal(err)
			}
			// The rule holds its own immutable ref, not a pointer to mutable test intent.
			ref := b.Ref
			r.Binding = &ref
			r.Revision = "runtime"
			p := PeerStatus{Rule: r.ID, Revision: r.Revision, State: "ready", Updated: now}
			valid := true
			if tt.change != nil {
				tt.change(s, &b, &r, &p, &valid)
			}
			before := model.Digest([]any{s, b, r, p})
			got := diagnoseBinding(b, "consumer", s, valid, r, p, now)
			if got.Code != tt.code {
				t.Fatalf("got %+v, want %s", got, tt.code)
			}
			if before != model.Digest([]any{s, b, r, p}) {
				t.Fatal("diagnostics mutated state")
			}
		})
	}
}

func TestBindingReadFiltersReplacedRevisionAndRemainsAuthenticated(t *testing.T) {
	m := managerFixture(t)
	s, b := resourceFixture(t)
	now := time.Now()
	m.mu.Lock()
	m.identity.NodeID = b.Consumer
	m.mu.Unlock()
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(s, now.Add(time.Minute))
	r, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	r.Revision = "runtime"
	m.peering.rules[r.ID] = r
	m.peering.statuses[r.ID] = PeerStatus{Rule: r.ID, Revision: r.Revision, State: "ready", Updated: now}
	auth := clientLogin(t, m)
	read := func() struct {
		Diagnostics map[string]bindingDiagnostic
		Statuses    map[string]PeerStatus
	} {
		t.Helper()
		resp := call(m.Handler(), "GET", "/api/bindings", nil, auth)
		if resp.Code != 200 {
			t.Fatal(resp.Body.String())
		}
		var v struct {
			Diagnostics map[string]bindingDiagnostic
			Statuses    map[string]PeerStatus
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := read(); got.Diagnostics[b.Ref.ID].Code != "ready" || len(got.Statuses) != 1 {
		t.Fatal(got)
	}
	m.bindings.disk.Bindings[0].Ref.Revision = security.RandomID()
	if got := read(); got.Diagnostics[b.Ref.ID].Code != "awaiting_assignment" || got.Diagnostics[b.Ref.ID].Updated != nil || len(got.Statuses) != 0 {
		t.Fatal("old ready leaked to replacement", got)
	}
	m.acceptResourceView(nil, time.Time{})
	if got := read(); got.Diagnostics[b.Ref.ID].Code != "authorization_missing" {
		t.Fatal(got)
	}
	if got := call(m.Handler(), "GET", "/api/bindings", nil, nil); got.Code != 401 {
		t.Fatal("anonymous diagnostics")
	}
}
