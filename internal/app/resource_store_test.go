package app

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/security"
	"stunturn/internal/storage"
)

func resourceFixture(t *testing.T) (*resourceState, model.AccessBinding) {
	t.Helper()
	local := model.Service{ID: "exit-service", Name: "test", Kind: "exit", Hosts: []string{"*"}, Ports: []uint16{443}, Enabled: true}
	def, err := publishedDefinition("test-network", "provider", local)
	if err != nil {
		t.Fatal(err)
	}
	s := &resourceState{Schema: 1, Network: "test-network", Services: []publishedService{{Definition: def, Local: local}}}
	grant, err := createResourceGrant(s, grantRequest{ID: security.RandomID(), Service: def.Ref, Consumer: "consumer", Limits: model.ResourceLimits{Sessions: 1, ByPayload: map[model.Payload]int{model.Stream: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	s.Grants = []model.AccessGrant{grant}
	b := model.AccessBinding{Schema: 1, Name: "test", Ref: model.ResourceRef{Network: s.Network, ID: security.RandomID(), Revision: security.RandomID()}, Grant: grant.Ref, Consumer: grant.Consumer, Profile: "omnilink-wireguard-v1", PathPolicy: "https", Enabled: true, Access: model.AccessSpec{Mode: "proxy", Protocol: "http", Listen: "127.0.0.1:19443", Networks: []string{"tcp"}, Families: []string{"ipv4"}}}
	return s, b
}
func cloneResources(t *testing.T, s *resourceState) *resourceState {
	t.Helper()
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	var d resourceState
	if e = json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	return &d
}
func TestResourcePersistenceFenceAndImmutableAuthority(t *testing.T) {
	s, b := resourceFixture(t)
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(DiskState{Resources: s})
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		Rules []PeerRule `json:"peer_rules"`
	}
	if json.Unmarshal(raw, &old) == nil {
		t.Fatal("old reader silently accepted new authority")
	}
	var restored DiskState
	if err = json.Unmarshal(raw, &restored); err != nil || model.Digest(restored.Resources) != model.Digest(s) {
		t.Fatal("roundtrip", err)
	}
	for name, mutate := range map[string]func(*resourceState){
		"limits":         func(v *resourceState) { v.Grants[0].Limits.Sessions = 2 },
		"consumer":       func(v *resourceState) { v.Grants[0].Consumer = "different" },
		"remove grant":   func(v *resourceState) { v.Grants = nil },
		"remove service": func(v *resourceState) { v.Services = nil },
		"network":        func(v *resourceState) { v.Network = "different" },
	} {
		t.Run(name, func(t *testing.T) {
			next := cloneResources(t, s)
			mutate(next)
			if resourceTransition(s, next) == nil {
				t.Fatal("immutable authority changed")
			}
		})
	}
	if resourceTransition(s, nil) == nil {
		t.Fatal("downgrade accepted")
	}
	revoked := cloneResources(t, s)
	revoked.Grants[0].Enabled = false
	revoked.Services[0].Revoked = true
	if err := resourceTransition(s, revoked); err != nil {
		t.Fatal(err)
	}
	if resourceTransition(revoked, s) == nil {
		t.Fatal("revocation undone")
	}
	if _, err := resourceRule(revoked, b); err == nil {
		t.Fatal("revoked rule executable")
	}
	store, err := openStore(filepath.Join(t.TempDir(), "authority.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.update(func(d *DiskState) error { d.Resources = s; return nil }); err != nil {
		t.Fatal(err)
	}
	before := model.Digest(store.snapshot())
	if store.update(func(d *DiskState) error { d.Resources = nil; return nil }) == nil || store.replace(DiskState{}) == nil || model.Digest(store.snapshot()) != before {
		t.Fatal("store downgrade changed authority")
	}
	reopened, err := openStore(store.path)
	if err != nil || model.Digest(reopened.snapshot().Resources) != model.Digest(s) {
		t.Fatal("restart", err)
	}
	// Replaying an older committed log during recovery must not roll back disk state.
	if err = (&clusterState{store}).Replace([]byte(`{"revision":0,"peer_rules":[]}`)); err != nil {
		t.Fatal(err)
	}
	if model.Digest(store.snapshot()) != before {
		t.Fatal("FSM recovery rolled state back")
	}
}
func TestResourceJournalAndProjection(t *testing.T) {
	s, b := resourceFixture(t)
	s.Migrations = []resourceMigration{{ID: security.RandomID(), Hash: model.Digest(b), LegacyID: "old", LegacyRevision: "old-rev", Binding: b, State: "prepared"}}
	next := cloneResources(t, s)
	next.Migrations[0].State = "complete"
	if err := resourceTransition(s, next); err != nil {
		t.Fatal(err)
	}
	if resourceTransition(next, s) == nil {
		t.Fatal("completed migration rolled back")
	}
	forged := cloneResources(t, s)
	forged.Migrations[0].Binding.Access.Listen = "127.0.0.1:19444"
	if resourceTransition(s, forged) == nil {
		t.Fatal("migration template replaced")
	}
	consumer := resourceViewFor(s, "consumer")
	provider := resourceViewFor(s, "provider")
	other := resourceViewFor(s, "other")
	if consumer.validate() != nil || provider.validate() != nil || other.validate() != nil || len(consumer.Migrations) != 1 || len(provider.Migrations) != 0 || len(other.Grants) != 0 || len(other.Services) != 0 {
		t.Fatal("resource disclosure or malformed projection")
	}
}
func TestResourceBindingPersistenceAndLocalStop(t *testing.T) {
	m := managerFixture(t)
	s, b := resourceFixture(t)
	m.mu.Lock()
	m.identity.NodeID = b.Consumer
	m.mu.Unlock()
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	auth := clientLogin(t, m)
	req := bindingRequest{ID: security.RandomID(), Binding: b}
	r := call(m.Handler(), "POST", "/api/bindings", req, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var saved model.AccessBinding
	if json.Unmarshal(r.Body.Bytes(), &saved) != nil {
		t.Fatal(r.Body.String())
	}
	assigned, err := resourceRule(s, saved)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.checkLocalBinding(assigned); err != nil {
		t.Fatal(err)
	}
	altered := assigned
	spec := *assigned.Access
	spec.Listen = "127.0.0.1:19446"
	altered.Access = &spec
	altered.Listen = spec.Listen
	if m.checkLocalBinding(altered) == nil {
		t.Fatal("same reference replaced local listener intent")
	}
	again := call(m.Handler(), "POST", "/api/bindings", req, auth)
	if again.Code != 200 || again.Body.String() != r.Body.String() {
		t.Fatal("non-idempotent create", again.Body.String())
	}
	restart, err := openBindings(m.bindings.path)
	if err != nil || len(restart.disk.Bindings) != 1 || restart.disk.Bindings[0].Ref != saved.Ref || restart.view != nil {
		t.Fatal("binding not durable or cached authority restored", err)
	}
	disk, _ := os.ReadFile(m.bindings.path)
	if strings.Contains(string(disk), "provider") {
		t.Fatal("provider authority copied into binding store")
	}
	changed := req
	changed.Binding.Access.Listen = "127.0.0.1:19445"
	if call(m.Handler(), "POST", "/api/bindings", changed, auth).Code != 409 {
		t.Fatal("request ID collision accepted")
	}
	m.acceptResourceView(s, time.Now().Add(-time.Second))
	changed.ID = security.RandomID()
	if call(m.Handler(), "POST", "/api/bindings", changed, auth).Code != 409 {
		t.Fatal("expired authorization allowed new binding")
	}
	saved.Enabled = false
	update := bindingRequest{ID: security.RandomID(), Expected: saved.Ref.Revision, Binding: saved}
	r = call(m.Handler(), "PUT", "/api/bindings/"+saved.Ref.ID, update, auth)
	if r.Code != 200 {
		t.Fatal("offline stop", r.Body.String())
	}
	if call(m.Handler(), "PUT", "/api/bindings/"+saved.Ref.ID, bindingRequest{ID: security.RandomID(), Expected: update.Expected, Binding: saved}, auth).Code != 409 {
		t.Fatal("stale revision allowed")
	}
	if json.Unmarshal(r.Body.Bytes(), &saved) != nil {
		t.Fatal(r.Body.String())
	}
	if err = storage.WriteJSON(m.bindings.path, m.bindings.disk); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(m.bindings.path, append(disk, []byte(" {}")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = openBindings(m.bindings.path); err == nil {
		t.Fatal("trailing corruption accepted")
	}
	if len(s.Grants) != 1 || !s.Grants[0].Enabled {
		t.Fatal("local stop changed grant")
	}
}
func TestResourceBindingsShareGrantBudgetAndValidateScope(t *testing.T) {
	m := managerFixture(t)
	s, b := resourceFixture(t)
	m.mu.Lock()
	m.identity.NodeID = "provider"
	m.mu.Unlock()
	m.peering.services = []TCPService{s.Services[0].Local}
	one, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	b.Ref.ID = security.RandomID()
	b.Access.Listen = "127.0.0.1:19445"
	two, err := resourceRule(s, b)
	if err != nil {
		t.Fatal(err)
	}
	m.peering.rules = map[string]PeerRule{one.ID: one, two.ID: two}
	c1 := m.exitPolicy(one)
	c2 := m.exitPolicy(two)
	first, err := c1.Budget.Acquire(model.Stream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c2.Budget.Acquire(model.Stream); err == nil {
		t.Fatal("second binding got separate grant quota")
	}
	first()
	second, err := c2.Budget.Acquire(model.Stream)
	if err != nil {
		t.Fatal(err)
	}
	second()
	if err = validateExecution(two); err != nil {
		t.Fatal(err)
	}
	broken := two
	broken.ResourceGrant = nil
	if validateExecution(broken) == nil || m.checkLocalBinding(broken) == nil {
		t.Fatal("partial authoritative contract accepted")
	}
	b.Access.Networks = []string{"udp"}
	if _, err = resourceRule(s, b); err == nil {
		t.Fatal("TCP grant expanded to UDP")
	}
	// A real guarded socket observes revocation without another controller request.
	left, right := net.Pipe()
	defer right.Close()
	conn, err := c1.Dial(context.Background(), "tcp", "8.8.8.8:443", net.DefaultResolver, func(context.Context, string, string) (net.Conn, error) { return left, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	m.peering.mu.Lock()
	delete(m.peering.rules, one.ID)
	m.peering.mu.Unlock()
	right.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = right.Read(make([]byte, 1)); err == nil {
		t.Fatal("revocation did not close socket")
	} else {
		var e net.Error
		if errors.As(err, &e) && e.Timeout() {
			t.Fatal("revocation timeout")
		}
	}
}

func TestResourceNetworkAndExplicitLimits(t *testing.T) {
	s, b := resourceFixture(t)
	if _, err := createResourceGrant(s, grantRequest{ID: security.RandomID(), Service: s.Services[0].Definition.Ref, Consumer: b.Consumer, Limits: model.ResourceLimits{ByPayload: map[model.Payload]int{model.Stream: 1}}}); err == nil {
		t.Fatal("partial limits silently replaced with broader defaults")
	}
	store, err := openStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = store.update(func(d *DiskState) error { d.Resources = s; return nil }); err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	if _, err = newNodePlane(PlaneConfig{Mode: "local", ID: "node", Network: "different-network"}, key, store, nil, nil, true); err == nil {
		t.Fatal("foreign resource store accepted")
	}
	p := &nodePlane{config: PlaneConfig{Mode: "local", Network: "different-network"}, store: store}
	if p.install(authorityView{State: DiskState{Resources: s}}) == nil {
		t.Fatal("foreign resource cache accepted")
	}
	raw, _ := json.Marshal(DiskState{Resources: s})
	if p.commit(raw) == nil {
		t.Fatal("foreign resource transaction accepted")
	}
}
