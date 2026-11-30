package app

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/security"
)

func activateTestResources(t *testing.T, g *Gateway, auth map[string]string, network string) {
	t.Helper()
	r := call(g.ConsoleHandler(), "POST", "/api/resources/activate", map[string]string{"network": network}, auth)
	if r.Code != 200 {
		t.Fatal("activate", r.Body.String())
	}
}
func publishTestResource(t *testing.T, m *ClientManager, id string) model.ResourceRef {
	t.Helper()
	r := call(m.Handler(), "POST", "/api/services/"+id+"/publish", map[string]string{"request_id": security.RandomID()}, clientLogin(t, m))
	if r.Code != 200 {
		t.Fatal("publish", r.Body.String())
	}
	var ref model.ResourceRef
	if err := json.Unmarshal(r.Body.Bytes(), &ref); err != nil {
		t.Fatal(err)
	}
	return ref
}
func grantTestResource(t *testing.T, g *Gateway, auth map[string]string, ref model.ResourceRef, consumer string, prefixes ...string) model.AccessGrant {
	t.Helper()
	if len(prefixes) == 0 {
		prefixes = []string{"10.40.0.0/24"}
	}
	req := grantRequest{ID: security.RandomID(), Service: ref, Consumer: consumer}
	service, _ := g.store.snapshot().Resources.service(ref)
	if service.Definition.Kind == "egress" {
		if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/activate", map[string]bool{}, auth); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		var a model.AddressAllocation
		for _, existing := range g.store.snapshot().Resources.Addresses {
			if existing.Owner == consumer && existing.Enabled {
				a = existing
				break
			}
		}
		if a.Ref.ID == "" {
			input := addressRequest{ID: security.RandomID(), Owner: consumer, RoutingDomain: "mesh", Prefixes: prefixes, ExpiresAt: time.Now().Add(time.Hour)}
			r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", input, auth)
			if r.Code != 200 {
				t.Fatal(r.Body.String())
			}
			if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
				t.Fatal(err)
			}
		}
		req.Sources = &model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}
	}

	r := call(g.ConsoleHandler(), "POST", "/api/resources/grants", req, auth)
	if r.Code != 200 {
		t.Fatal("grant", r.Body.String())
	}
	var grant model.AccessGrant
	if err := json.Unmarshal(r.Body.Bytes(), &grant); err != nil {
		t.Fatal(err)
	}
	retry := call(g.ConsoleHandler(), "POST", "/api/resources/grants", req, auth)
	if retry.Code != 200 || retry.Body.String() != r.Body.String() {
		t.Fatal("grant retry changed policy", retry.Body.String())
	}
	return grant
}
func bindTestResource(t *testing.T, m *ClientManager, auth map[string]string, grant model.AccessGrant, spec model.AccessSpec, profiles ...string) model.AccessBinding {
	t.Helper()
	profile := "omnilink-wireguard-v1"
	if len(profiles) > 0 {
		profile = profiles[0]
	}
	req := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Name: "local-access", Grant: grant.Ref, Access: spec, Profile: profile, PathPolicy: "https", Enabled: true}}
	r := call(m.Handler(), "POST", "/api/bindings", req, auth)
	if r.Code != 200 {
		t.Fatal("bind", r.Body.String())
	}
	var b model.AccessBinding
	if err := json.Unmarshal(r.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}
func nodeTestAuth(m *ClientManager) map[string]string {
	s := m.snapshot()
	return map[string]string{"Authorization": "Bearer " + s.Token, "X-Node-ID": s.NodeID}
}
func TestResourceMigrationDurableImportAndLostAcknowledgement(t *testing.T) {
	g, server := enrollmentFixture(t)
	g.config.ResourceContracts = true
	source, dest := managerFixture(t), managerFixture(t)
	for _, m := range []*ClientManager{source, dest} {
		if r := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": server.URL, "name": "migration-test", "code": mintInvite(t, g)}, clientLogin(t, m)); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
	}
	service := TCPService{Name: "migration", Target: "127.0.0.1:18080", Enabled: true}
	if r := call(source.Handler(), "POST", "/api/services", service, clientLogin(t, source)); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	service = source.peering.report().Services[0]
	for _, m := range []*ClientManager{source, dest} {
		if r := call(g.ConsoleHandler(), "POST", "/node-api/peer-config", m.peerReport(), nodeTestAuth(m)); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
	}
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	old := PeerRule{Name: "legacy", Provider: source.snapshot().NodeID, Consumer: dest.snapshot().NodeID, Service: service.ID, Listen: accessTestAddress(t), Mode: "https", Enabled: true}
	r := call(g.ConsoleHandler(), "POST", "/api/peers", old, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	json.Unmarshal(r.Body.Bytes(), &old)
	activateTestResources(t, g, auth, "test-network")
	ref := publishTestResource(t, source, service.ID)
	stage := migrationRequest{ID: security.RandomID(), Rule: old.ID, Revision: old.Revision, Service: ref}
	r = call(g.ConsoleHandler(), "POST", "/api/resources/migrations", stage, auth)
	if r.Code != 200 {
		t.Fatal("prepare", r.Body.String())
	}
	var migration resourceMigration
	if err := json.Unmarshal(r.Body.Bytes(), &migration); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if r = call(g.ConsoleHandler(), "POST", "/api/resources/migrations", stage, auth); r.Code != 200 {
			t.Fatal("prepare retry", r.Body.String())
		}
	}
	if len(g.store.snapshot().PeerRules) != 1 || len(g.store.snapshot().Resources.Grants) != 1 {
		t.Fatal("offline B lost old rule or got duplicate grants")
	}
	dest.acceptResourceView(resourceViewFor(g.store.snapshot().Resources, dest.snapshot().NodeID), time.Now().Add(time.Minute))
	r = call(dest.Handler(), "POST", "/api/bindings/import", map[string]string{"migration_id": migration.ID}, clientLogin(t, dest))
	if r.Code != 200 {
		t.Fatal("import", r.Body.String())
	}
	onDisk, err := openBindings(dest.bindings.path)
	if err != nil || len(onDisk.disk.Bindings) != 1 || model.Digest(onDisk.disk.Bindings[0]) != model.Digest(migration.Binding) {
		t.Fatal("binding not durably stored before ack", err)
	}
	if len(g.store.snapshot().PeerRules) != 1 {
		t.Fatal("import bypassed explicit ack")
	}
	// The provider cannot acknowledge B's local import.
	r = call(g.ConsoleHandler(), "POST", "/node-api/resources/migrations/"+migration.ID+"/complete", migration.Binding, nodeTestAuth(source))
	if r.Code != 409 {
		t.Fatal("other node acknowledged binding", r.Code)
	}
	forged := migration.Binding
	forged.Access.Listen = accessTestAddress(t)
	r = call(g.ConsoleHandler(), "POST", "/node-api/resources/migrations/"+migration.ID+"/complete", forged, nodeTestAuth(dest))
	if r.Code != 409 {
		t.Fatal("forged acknowledgement", r.Code)
	}
	// A declaration drift between prepare and cutover must leave the old rule.
	g.peering.mu.Lock()
	report := g.peering.catalog[source.snapshot().NodeID]
	prior := report.Services[0]
	report.Services[0].Target = "127.0.0.1:18081"
	g.peering.catalog[source.snapshot().NodeID] = report
	g.peering.mu.Unlock()
	r = call(g.ConsoleHandler(), "POST", "/node-api/resources/migrations/"+migration.ID+"/complete", migration.Binding, nodeTestAuth(dest))
	if r.Code != 409 || len(g.store.snapshot().PeerRules) != 1 {
		t.Fatal("provider changed during migration", r.Code)
	}
	g.peering.mu.Lock()
	report.Services[0] = prior
	g.peering.catalog[source.snapshot().NodeID] = report
	g.peering.mu.Unlock()
	// Commit, discard the successful reply, restart B, then resume from stale prepared view.
	r = call(g.ConsoleHandler(), "POST", "/node-api/resources/migrations/"+migration.ID+"/complete", migration.Binding, nodeTestAuth(dest))
	if r.Code != 200 {
		t.Fatal("cutover", r.Body.String())
	}
	restarted, err := NewClientManager(dest.config)
	if err != nil {
		t.Fatal(err)
	}
	restarted.acceptResourceView(dest.bindings.view, time.Now().Add(time.Minute))
	restarted.resumeResourceMigrations(context.Background())
	state := g.store.snapshot()
	if len(state.PeerRules) != 0 || len(state.Resources.Grants) != 1 || state.Resources.Migrations[0].State != "complete" {
		t.Fatal("lost reply duplicated or reverted migration")
	}
	if r = call(g.ConsoleHandler(), "POST", "/api/resources/migrations/"+migration.ID+"/cancel", nil, auth); r.Code != 409 {
		t.Fatal("completed migration rolled back")
	}
	// Report the restored binding: its runtime rule is derived, never persisted as legacy authority.
	r = call(g.ConsoleHandler(), "POST", "/node-api/peer-config", restarted.peerReport(), nodeTestAuth(restarted))
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var assignments peerAssignments
	if err = json.Unmarshal(r.Body.Bytes(), &assignments); err != nil {
		t.Fatal(err)
	}
	if len(assignments.Rules) != 1 || assignments.Rules[0].ResourceGrant == nil || assignments.Rules[0].Binding == nil || assignments.Rules[0].Listen != old.Listen {
		t.Fatal("migrated binding not assigned", r.Body.String())
	}
	if call(g.ConsoleHandler(), http.MethodPost, "/node-api/resources/services", publishRequest{ID: security.RandomID(), Service: service}, nil).Code != 401 {
		t.Fatal("anonymous service publication")
	}
}

func TestResourceActivationRejectsMixedAuthorityReaders(t *testing.T) {
	_, gs, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"c": 0})
	g := gs[0]
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/activate", map[string]string{"network": "authority-fault-network"}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if r.Code != 409 || g.store.snapshot().Resources != nil {
		t.Fatal("activated with old voter", r.Code, r.Body.String())
	}
}

func TestResourceActivationSerializesWithMemberChanges(t *testing.T) {
	g, _ := enrollmentFixture(t)
	g.config.ResourceContracts = true
	_, key, _ := ed25519.GenerateKey(nil)
	p, err := newNodePlane(PlaneConfig{ID: "controller", Network: "activation-network", Mode: "local"}, key, g.store, nil, g, true)
	if err != nil {
		t.Fatal(err)
	}
	g.plane = p
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	p.membershipMu.Lock()
	result := make(chan int, 1)
	go func() {
		result <- call(g.ConsoleHandler(), "POST", "/api/resources/activate", map[string]string{"network": p.config.Network}, auth).Code
	}()
	select {
	case code := <-result:
		if code != 409 {
			t.Error("activation raced membership", code)
		}
	case <-time.After(time.Second):
		t.Error("activation deadlocked behind membership")
	}
	p.membershipMu.Unlock()
	if g.store.snapshot().Resources != nil {
		t.Fatal("busy activation committed")
	}
	activateTestResources(t, g, auth, p.config.Network)
	raw, err := os.ReadFile(g.store.path + ".pre-resources.json")
	if err != nil {
		t.Fatal(err)
	}
	var backup DiskState
	if err = json.Unmarshal(raw, &backup); err != nil || backup.Resources != nil {
		t.Fatal("pre-migration backup", err)
	}
}
