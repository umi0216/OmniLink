package app

import (
	"fmt"
	"os"
	"stunturn/internal/model"
	"testing"
	"time"
)

func TestKnownResourceRevocationsSurviveStaleViewsAndRestart(t *testing.T) {
	for _, kind := range []string{"grant", "service", "source", "target"} {
		t.Run(kind, func(t *testing.T) {
			s, b := nativeFixture(t)
			p, err := resourceRule(s, b)
			if err != nil {
				t.Fatal(err)
			}
			m := managerFixture(t)
			m.identity.NodeID = "consumer"
			m.acceptResourceView(s, time.Now().Add(time.Minute))
			if err := m.checkKnownResourceDenial(p); err != nil {
				t.Fatal(err)
			}
			revoked := cloneResources(t, s)
			switch kind {
			case "grant":
				revoked.Grants[0].Enabled = false
			case "service":
				revoked.Services[0].Revoked = true
			case "source":
				revoked.Addresses[1].Enabled = false
			case "target":
				revoked.Addresses[0].Enabled = false
			}
			m.acceptResourceView(revoked, time.Now().Add(time.Minute))
			if err := m.checkKnownResourceDenial(p); err == nil {
				t.Fatal("explicit revocation not applied")
			}
			m.acceptResourceView(s, time.Now().Add(time.Minute))
			if err := m.checkKnownResourceDenial(p); err == nil {
				t.Fatal("older view resurrected authority")
			}
			if _, err := m.bindings.plan(b); err == nil {
				t.Fatal("stale view offered a revoked binding plan")
			}
			if r := call(m.Handler(), "POST", "/api/bindings/plan", bindingRequest{Binding: b}, clientLogin(t, m)); r.Code != 409 {
				t.Fatal("preview accepted known revocation", r.Code, r.Body.String())
			}
			reopened, err := openBindings(m.bindings.path)
			if err != nil {
				t.Fatal(err)
			}
			m.bindings = reopened
			if err := m.checkKnownResourceDenial(p); err == nil {
				t.Fatal("restart lost revocation")
			}
		})
	}
}

func TestRevocationJournalCapacityIsBoundedAndDurablyClosed(t *testing.T) {
	s, b := nativeFixture(t)
	p, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.bindings.denials = map[resourceDenial]bool{}
	for i := range 4096 {
		ref := model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "test", fmt.Sprint(i)), Revision: model.Digest(i)}
		m.bindings.denials[resourceDenial{"grant", ref}] = true
	}
	s.Grants[0].Enabled = false
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	if len(m.bindings.denials) != 4096 || !m.bindings.denialExhausted || m.checkKnownResourceDenial(p) == nil {
		t.Fatal("unbounded or open exhausted journal")
	}
	reopened, err := openBindings(m.bindings.path)
	if err != nil {
		t.Fatal(err)
	}
	m.bindings = reopened
	if !reopened.denialExhausted || m.checkKnownResourceDenial(p) == nil {
		t.Fatal("restart erased capacity fence")
	}
	if err := os.WriteFile(m.bindings.path+".revocations.json", []byte(`{"schema":1,"entries":[{"kind":"invented"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openBindings(m.bindings.path); err == nil {
		t.Fatal("corrupt revocation journal ignored")
	}
}

func TestRevocationJournalWriteFailureClosesResourceAccessUntilDurable(t *testing.T) {
	s, b := nativeFixture(t)
	p, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	journal := m.bindings.path + ".revocations.json"
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	revoked := cloneResources(t, s)
	revoked.Grants[0].Enabled = false
	m.acceptResourceView(revoked, time.Now().Add(time.Minute))
	other := p
	g := *p.ResourceGrant
	g.Ref.ID = resourceRefID(s.Network, "test", "unrelated")
	other.ResourceGrant = &g
	if m.checkKnownResourceDenial(p) == nil || m.checkKnownResourceDenial(other) == nil || m.bindings.view != nil {
		t.Fatal("failed durable write left resource access open")
	}
	if err := os.Remove(journal); err != nil {
		t.Fatal(err)
	}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	if m.checkKnownResourceDenial(p) == nil || m.checkKnownResourceDenial(other) != nil {
		t.Fatal("retry forgot denial or retained unrelated outage")
	}
	reopened, err := openBindings(m.bindings.path)
	if err != nil || !reopened.denials[resourceDenial{"grant", p.ResourceGrant.Ref}] {
		t.Fatal("pending denial not persisted", err)
	}
}

func TestAbsentResourceAndInvalidViewCannotInventRevocation(t *testing.T) {
	s, b := nativeFixture(t)
	p, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	view := cloneResources(t, s)
	view.Grants = nil
	m.acceptResourceView(view, time.Now().Add(time.Minute))
	if m.checkKnownResourceDenial(p) != nil {
		t.Fatal("absence treated as permanent revocation")
	}
	invalid := cloneResources(t, s)
	invalid.Schema = 0
	invalid.Grants[0].Enabled = false
	m.acceptResourceView(invalid, time.Now().Add(time.Minute))
	if m.checkKnownResourceDenial(p) != nil {
		t.Fatal("invalid view poisoned denial knowledge")
	}
	if len(m.bindings.denials) != 0 {
		t.Fatal("unexpected journal entries")
	}
}
