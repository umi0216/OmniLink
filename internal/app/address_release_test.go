package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/security"
)

func startTestAddressRelease(t *testing.T, g *Gateway, auth map[string]string, a model.AddressAllocation) (addressRelease, addressReleaseRequest) {
	t.Helper()
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/release/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	in := addressReleaseRequest{ID: security.RandomID(), Ref: a.Ref}
	path := "/api/resources/addresses/" + a.Ref.ID + "/release"
	r := call(g.ConsoleHandler(), "POST", path, in, auth)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	var v addressRelease
	if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	retry := call(g.ConsoleHandler(), "POST", path, in, auth)
	if retry.Code != 200 || retry.Body.String() != r.Body.String() {
		t.Fatal("start retry changed barrier", retry.Body.String())
	}
	return v, in
}
func reportTestFence(g *Gateway, v addressRelease, at time.Time) {
	g.peering.mu.Lock()
	defer g.peering.mu.Unlock()
	for _, p := range v.Participants {
		g.peering.seen[p.Node] = at
		g.peering.catalog[p.Node] = peerReport{AddressFences: []addressFenceAck{{v.Allocation, v.Challenge, p.Identity}}}
	}
}
func TestAddressReleaseBarrierReuseAndOldReferenceDenial(t *testing.T) {
	g, auth, a := renewalFixture(t)
	v, _ := startTestAddressRelease(t, g, auth, a)
	path := "/api/resources/addresses/" + a.Ref.ID + "/release/finish"
	finish := addressReleaseRequest{ID: security.RandomID(), Ref: a.Ref, Challenge: v.Challenge}
	for _, headers := range []map[string]string{nil, {"Cookie": auth["Cookie"]}} {
		if r := call(g.ConsoleHandler(), "POST", path, finish, headers); r.Code == 200 {
			t.Fatal("unprotected release")
		}
	}
	if r := call(g.ConsoleHandler(), "POST", path, finish, auth); r.Code != 409 {
		t.Fatal("offline owner waived", r.Code)
	}
	// Pending barrier still reserves both families.
	before := g.store.snapshot().Resources
	if len(before.reservedAddresses()) != 1 || before.Addresses[0].Enabled {
		t.Fatal("not revoked or released prematurely")
	}
	reportTestFence(g, v, time.Now().Add(-time.Minute))
	if r := call(g.ConsoleHandler(), "POST", path, finish, auth); r.Code != 409 {
		t.Fatal("stale report accepted")
	}
	reportTestFence(g, v, time.Now())
	bad := finish
	bad.Challenge = model.Digest("different")
	if r := call(g.ConsoleHandler(), "POST", path, bad, auth); r.Code != 409 {
		t.Fatal("wrong challenge accepted")
	}
	if r := call(g.ConsoleHandler(), "POST", path, finish, auth); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if r := call(g.ConsoleHandler(), "POST", path, finish, auth); r.Code != 200 {
		t.Fatal("finish retry failed", r.Body.String())
	}
	if err := g.store.update(func(d *DiskState) error { d.Nodes = append(d.Nodes, EnrolledNode{ID: "next-owner"}); return nil }); err != nil {
		t.Fatal(err)
	}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", automaticAddressRequest{ID: security.RandomID(), Pool: *a.Pool, Owner: "next-owner", Count: 1, ExpiresAt: time.Now().Add(time.Hour)}, auth)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	var next model.AddressAllocation
	if err := json.Unmarshal(r.Body.Bytes(), &next); err != nil {
		t.Fatal(err)
	}
	if next.Generation != 2 || next.Ref == a.Ref || model.Digest(next.Prefixes) != model.Digest(a.Prefixes) {
		t.Fatal("ownership not fenced", next)
	}
	state := g.store.snapshot().Resources
	old := &model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}
	if _, err := model.ResolveSources(state.Network, a.Owner, old, state.Addresses); err == nil {
		t.Fatal("old reference revived")
	}
	fresh := &model.SourceAuthorization{RoutingDomain: next.RoutingDomain, Allocations: []model.ResourceRef{next.Ref}, Prefixes: next.Prefixes}
	if _, err := model.ResolveSources(state.Network, next.Owner, fresh, state.Addresses); err != nil {
		t.Fatal(err)
	}
	if err := g.store.update(func(d *DiskState) error { d.Resources.AddressReleases[0].State = "draining"; return nil }); err == nil {
		t.Fatal("barrier reopened")
	}
	if err := g.store.update(func(d *DiskState) error { d.Resources.AddressReleases[0].Participants = nil; return nil }); err == nil {
		t.Fatal("participants removed")
	}
	if err := g.store.update(func(d *DiskState) error { d.Resources.Addresses[1].Generation = 1; return nil }); err == nil {
		t.Fatal("generation reverted")
	}
	// The persisted tombstone and generation survive full authority encoding.
	raw, err := json.Marshal(g.store.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var restored DiskState
	if err = json.Unmarshal(raw, &restored); err != nil || !restored.Resources.addressReleased(a.Ref) {
		t.Fatal("release lost on restart", err)
	}
}
func TestAddressReleaseIdentityCannotBeReplaced(t *testing.T) {
	g, auth, a := renewalFixture(t)
	v, _ := startTestAddressRelease(t, g, auth, a)
	reportTestFence(g, v, time.Now())
	if err := g.store.update(func(d *DiskState) error { d.Nodes[0].Token = "replacement-token"; return nil }); err != nil {
		t.Fatal(err)
	}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/"+a.Ref.ID+"/release/finish", addressReleaseRequest{ID: security.RandomID(), Ref: a.Ref, Challenge: v.Challenge}, auth)
	if r.Code != 409 {
		t.Fatal("replacement identity inherited old cleanup proof", r.Code)
	}
}
func TestAddressReleaseRejectsUnfencedAndCounterfeitTransitions(t *testing.T) {
	g, auth, a := renewalFixture(t)
	v, _ := startTestAddressRelease(t, g, auth, a)
	before := g.store.snapshot().Resources
	next := *before
	next.Addresses = append([]model.AddressAllocation(nil), before.Addresses...)
	duplicate := a
	duplicate.Ref.ID = security.RandomID()
	duplicate.Owner = "different"
	duplicate.Generation = 2
	next.Addresses = append(next.Addresses, duplicate)
	if err := resourceTransition(before, &next); err == nil {
		t.Fatal("draining prefix reused")
	}
	v.State = "released"
	initial := *before
	initial.AddressReleases = nil
	after := *before
	after.AddressReleases = []addressRelease{v}
	if err := resourceTransition(&initial, &after); err == nil {
		t.Fatal("release skipped draining commit")
	}
}
func TestAddressFenceRequiresDurableDenialWorkerJoinAndKernelCleanup(t *testing.T) {
	g, auth, a := renewalFixture(t)
	v, _ := startTestAddressRelease(t, g, auth, a)
	m := managerFixture(t)
	m.mu.Lock()
	m.identity.NodeID = a.Owner
	m.mu.Unlock()
	socket := filepath.Join(t.TempDir(), "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	dirty := true
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/status":
			var tx []network.Status
			if dirty {
				tx = []network.Status{{Owner: network.Owner{Network: a.Ref.Network, Node: a.Owner, Binding: "old"}, Transaction: "old"}}
			}
			json.NewEncoder(w).Encode(map[string]any{"transactions": tx})
		case "/domains":
			json.NewEncoder(w).Encode(map[string]any{"available": true, "domains": []any{}})
		default:
			http.NotFound(w, r)
		}
	})
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	defer server.Close()
	m.config.NetworkSocket = socket
	view := resourceViewFor(g.store.snapshot().Resources, a.Owner)
	m.acceptResourceView(view, time.Now().Add(time.Minute))
	m.refreshAddressFences(context.Background(), nil)
	if len(m.peerReport().AddressFences) != 0 {
		t.Fatal("kernel resources waived")
	}
	mu.Lock()
	dirty = false
	mu.Unlock()
	rule := PeerRule{Sources: &model.SourcePolicy{Allocations: []model.AddressAllocation{a}}}
	m.refreshAddressFences(context.Background(), map[string]*peerWorker{"old": {rule: rule}})
	if len(m.peerReport().AddressFences) != 0 {
		t.Fatal("running worker waived")
	}
	m.refreshAddressFences(context.Background(), nil)
	if got := m.peerReport().AddressFences; len(got) != 1 || got[0].Challenge != v.Challenge {
		t.Fatal("clean fence missing", got)
	}
	restarted, err := openBindings(m.bindings.path)
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.denials[resourceDenial{"address", a.Ref}] {
		t.Fatal("acknowledged denial was not durable")
	}
	m.bindings.mu.Lock()
	m.bindings.denialError = context.Canceled
	m.bindings.mu.Unlock()
	m.refreshAddressFences(context.Background(), nil)
	if len(m.peerReport().AddressFences) != 0 {
		t.Fatal("failed journal waived")
	}
}
func TestAddressReleaseLeaderChangeAndQuorumLoss(t *testing.T) {
	ctx, gs, _, stop := replicatedCoordinators(t)
	g := gs[0]
	for _, v := range gs {
		v.config.ResourceContracts = true
	}
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	if err := g.store.update(func(d *DiskState) error { d.Nodes = append(d.Nodes, EnrolledNode{ID: "consumer"}); return nil }); err != nil {
		t.Fatal(err)
	}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", addressRequest{ID: security.RandomID(), Owner: "consumer", RoutingDomain: "mesh", Prefixes: []string{"10.93.0.1/32"}, ExpiresAt: time.Now().Add(time.Hour)}, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var a model.AddressAllocation
	json.Unmarshal(r.Body.Bytes(), &a)
	v, in := startTestAddressRelease(t, g, auth, a)
	if err := g.plane.transfer(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	if r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses/"+a.Ref.ID+"/release", in, auth); r.Code != 200 {
		t.Fatal("leader retry", r.Body.String())
	}
	stop(1)
	reportTestFence(g, v, time.Now())
	path := "/api/resources/addresses/" + a.Ref.ID + "/release/finish"
	finish := addressReleaseRequest{ID: security.RandomID(), Ref: a.Ref, Challenge: v.Challenge}
	if r = call(g.ConsoleHandler(), "POST", path, finish, auth); r.Code != 200 {
		t.Fatal("one voter loss", r.Body.String())
	}
	stop(2)
	deadline := time.Now().Add(8 * time.Second)
	for g.cluster.Quorum() == nil && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	before := model.Digest(g.store.snapshot().Resources)
	r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses", addressRequest{ID: security.RandomID(), Owner: "consumer", RoutingDomain: a.RoutingDomain, Prefixes: a.Prefixes, ExpiresAt: time.Now().Add(time.Hour)}, auth)
	if r.Code == 200 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("minority reused address", r.Code)
	}
}
