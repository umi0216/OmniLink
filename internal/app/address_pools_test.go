package app

import (
	"encoding/json"
	"fmt"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"sync"
	"testing"
	"time"
)

func poolFixture(t *testing.T) (*Gateway, map[string]string, model.AddressPool) {
	t.Helper()
	g := newTestGateway(t)
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "test-network")
	if err := g.store.update(func(d *DiskState) error { d.Nodes = append(d.Nodes, EnrolledNode{ID: "consumer"}); return nil }); err != nil {
		t.Fatal(err)
	}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/ipam/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	in := poolRequest{ID: security.RandomID(), Name: "Mesh", RoutingDomain: "mesh", Prefixes: []string{"10.90.0.0/24", "fd42:90::/64"}}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/pools", in, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var p model.AddressPool
	if err := json.Unmarshal(r.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if retry := call(g.ConsoleHandler(), "POST", "/api/resources/pools", in, auth); retry.Code != 200 || retry.Body.String() != r.Body.String() {
		t.Fatal("pool idempotence")
	}
	return g, auth, p
}
func TestAutomaticAddressAuthorityConcurrentIdempotentAllocation(t *testing.T) {
	g, auth, p := poolFixture(t)
	var wg sync.WaitGroup
	results := make(chan model.AddressAllocation, 8)
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in := automaticAddressRequest{ID: security.RandomID(), Pool: p.Ref, Owner: "consumer", Count: 2, ExpiresAt: time.Now().Add(time.Hour)}
			r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth)
			if r.Code != 200 {
				errs <- r.Body.String()
				return
			}
			var a model.AddressAllocation
			if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
				errs <- err.Error()
				return
			}
			retry := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth)
			if retry.Code != 200 || retry.Body.String() != r.Body.String() {
				errs <- "retry changed allocation"
				return
			}
			results <- a
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	seen := map[string]bool{}
	for a := range results {
		if len(a.Prefixes) != 4 {
			t.Fatal(a)
		}
		for _, v := range a.Prefixes {
			if seen[v] {
				t.Fatal("duplicate", v)
			}
			seen[v] = true
		}
	}
	if len(seen) != 32 {
		t.Fatal("lost allocations", len(seen))
	}
	s := g.store.snapshot().Resources
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	view := resourceViewFor(s, "consumer")
	if len(view.Pools) != 1 || view.validate() != nil {
		t.Fatal("pool provenance absent from filtered view")
	}
}
func TestPoolSafetyAndRevocation(t *testing.T) {
	g, auth, p := poolFixture(t)
	in := automaticAddressRequest{ID: security.RandomID(), Pool: p.Ref, Owner: "consumer", Count: 1, ExpiresAt: time.Now().Add(time.Hour)}
	for _, headers := range []map[string]string{nil, {"Cookie": auth["Cookie"]}} {
		if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, headers); r.Code == 200 {
			t.Fatal("unprotected allocation")
		}
	}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var a model.AddressAllocation
	json.Unmarshal(r.Body.Bytes(), &a)
	manual := addressRequest{ID: security.RandomID(), Owner: "consumer", RoutingDomain: "mesh", Prefixes: []string{"10.90.0.77/32"}, ExpiresAt: in.ExpiresAt}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", manual, auth); r.Code != 409 {
		t.Fatal("manual pool bypass", r.Code)
	}
	conflict := poolRequest{ID: security.RandomID(), Name: "Overlap", RoutingDomain: "mesh", Prefixes: []string{"10.90.0.0/25"}}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/pools", conflict, auth); r.Code != 409 {
		t.Fatal("overlapping pools")
	}
	before := g.store.snapshot().Resources
	for name, change := range map[string]func(*resourceState){"delete": func(s *resourceState) { s.Pools = nil }, "expand": func(s *resourceState) { s.Pools[0].Prefixes = []string{"10.0.0.0/8"} }, "old-schema": func(s *resourceState) { s.Schema = 3 }, "foreign-pool": func(s *resourceState) {
		s.Addresses[0].Pool = &model.ResourceRef{Network: "foreign", ID: "bad", Revision: "bad"}
	}} {
		next := cloneResources(t, before)
		change(next)
		if resourceTransition(before, next) == nil {
			t.Fatal(name)
		}
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/addresses/"+a.Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	in.ID = security.RandomID()
	r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var b model.AddressAllocation
	json.Unmarshal(r.Body.Bytes(), &b)
	if b.Prefixes[0] == a.Prefixes[0] {
		t.Fatal("revoked address reused")
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/pools/"+p.Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	s := g.store.snapshot().Resources
	if !s.Addresses[1].Enabled {
		t.Fatal("pool disable revoked allocation")
	}
	in.ID = security.RandomID()
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth); r.Code != 409 {
		t.Fatal("disabled pool allocated")
	}
	next := cloneResources(t, s)
	next.Pools[0].Enabled = true
	if resourceTransition(s, next) == nil {
		t.Fatal("pool reactivated")
	}
}
func TestIPAMActivationRejectsOldAuthorityReader(t *testing.T) {
	_, gs, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"b": 3})
	g := gs[0]
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	before := model.Digest(g.store.snapshot().Resources)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/ipam/activate", map[string]bool{}, auth)
	if r.Code != 409 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal(fmt.Sprint(r.Code), r.Body.String())
	}
}

func TestIPAMQuorumLossAndLeaderChange(t *testing.T) {
	ctx, gs, _, stop := replicatedCoordinators(t)
	g := gs[0]
	for _, v := range gs {
		v.config.ResourceContracts = true
	}
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	if err := g.store.update(func(d *DiskState) error { d.Nodes = append(d.Nodes, EnrolledNode{ID: "ipam-consumer"}); return nil }); err != nil {
		t.Fatal(err)
	}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/ipam/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	in := poolRequest{ID: security.RandomID(), Name: "Fault pool", RoutingDomain: "mesh", Prefixes: []string{"10.92.0.0/24", "fd42:92::/64"}}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/pools", in, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var pool model.AddressPool
	json.Unmarshal(r.Body.Bytes(), &pool)
	allocation := automaticAddressRequest{ID: security.RandomID(), Pool: pool.Ref, Owner: "ipam-consumer", Count: 1, ExpiresAt: time.Now().Add(time.Hour)}
	r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", allocation, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	original := r.Body.String()
	if err := g.plane.transfer(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", allocation, auth)
	if r.Code != 200 || r.Body.String() != original {
		t.Fatal("leader change lost idempotence", r.Body.String())
	}
	stop(1)
	allocation.ID = security.RandomID()
	r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", allocation, auth)
	if r.Code != 200 {
		t.Fatal("single voter failure stopped allocation", r.Body.String())
	}
	stop(2)
	deadline := time.Now().Add(8 * time.Second)
	for g.cluster.Quorum() == nil && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	before := model.Digest(g.store.snapshot().Resources)
	allocation.ID = security.RandomID()
	r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", allocation, auth)
	if r.Code == 200 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("minority allocation changed authority", r.Code)
	}
	if len(g.store.snapshot().Resources.Addresses) != 2 {
		t.Fatal("lost committed addresses")
	}
}
