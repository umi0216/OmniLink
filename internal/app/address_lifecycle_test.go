package app

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"stunturn/internal/model"
	"stunturn/internal/security"
)

func renewalFixture(t *testing.T) (*Gateway, map[string]string, model.AddressAllocation) {
	t.Helper()
	g, auth, pool := poolFixture(t)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", automaticAddressRequest{ID: security.RandomID(), Pool: pool.Ref, Owner: "consumer", Count: 1, ExpiresAt: time.Now().Add(time.Hour)}, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var a model.AddressAllocation
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return g, auth, a
}

func renewalInput(a model.AddressAllocation) addressRenewalRequest {
	return addressRenewalRequest{ID: security.RandomID(), Ref: a.Ref, ExpectedRenewals: a.Renewals, ExpectedExpiry: a.ExpiresAt, ExpiresAt: a.ExpiresAt.Add(time.Hour)}
}

func TestAddressRenewalCASIdempotenceAndSourcePolicy(t *testing.T) {
	g, auth, a := renewalFixture(t)
	path := "/api/resources/addresses/" + a.Ref.ID + "/renew"
	in := renewalInput(a)
	if r := call(g.ConsoleHandler(), "POST", path, in, auth); r.Code != 409 {
		t.Fatal("old format accepted renewal", r.Code)
	}
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/lifecycle/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	for _, headers := range []map[string]string{nil, {"Cookie": auth["Cookie"]}} {
		if r := call(g.ConsoleHandler(), "POST", path, in, headers); r.Code == 200 {
			t.Fatal("unprotected renewal")
		}
	}
	wanted := &model.SourceAuthorization{RoutingDomain: a.RoutingDomain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}
	before, err := model.ResolveSources(a.Ref.Network, a.Owner, wanted, []model.AddressAllocation{a})
	if err != nil {
		t.Fatal(err)
	}
	r := call(g.ConsoleHandler(), "POST", path, in, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var renewed model.AddressAllocation
	if err := json.Unmarshal(r.Body.Bytes(), &renewed); err != nil {
		t.Fatal(err)
	}
	if renewed.Renewals != 1 || renewed.Ref != a.Ref || renewed.Generation != a.Generation || !renewed.ExpiresAt.Equal(in.ExpiresAt) {
		t.Fatal(renewed)
	}
	policy, err := model.ResolveSources(a.Ref.Network, a.Owner, wanted, g.store.snapshot().Resources.Addresses)
	if err != nil || !policy.ExpiresAt.Equal(in.ExpiresAt) || model.Digest(before) == model.Digest(policy) {
		t.Fatal("source plan did not change", err)
	}
	if retry := call(g.ConsoleHandler(), "POST", path, in, auth); retry.Code != 200 || retry.Body.String() != r.Body.String() {
		t.Fatal("renewal retry changed state")
	}
	in.ID = security.RandomID()
	if r := call(g.ConsoleHandler(), "POST", path, in, auth); r.Code != 409 {
		t.Fatal("stale renewal accepted")
	}
	var wg sync.WaitGroup
	results := make(chan int, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- call(g.ConsoleHandler(), "POST", path, renewalInput(renewed), auth).Code
		}()
	}
	wg.Wait()
	close(results)
	wins := 0
	for code := range results {
		if code == 200 {
			wins++
		} else if code != 409 {
			t.Fatal(code)
		}
	}
	if wins != 1 || g.store.snapshot().Resources.Addresses[0].Renewals != 2 {
		t.Fatal("concurrent renewals were not serialized", wins)
	}
	if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/addresses/"+a.Ref.ID, nil, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	in = renewalInput(g.store.snapshot().Resources.Addresses[0])
	if r := call(g.ConsoleHandler(), "POST", path, in, auth); r.Code != 409 {
		t.Fatal("revoked address renewed")
	}
}

func TestAddressRenewalTransitionCannotExpandOwnership(t *testing.T) {
	g, _, a := renewalFixture(t)
	before := g.store.snapshot().Resources
	before.Schema = 10
	for name, edit := range map[string]func(*model.AddressAllocation){
		"counter-only": func(a *model.AddressAllocation) { a.Renewals++ },
		"expiry-only":  func(a *model.AddressAllocation) { a.ExpiresAt = a.ExpiresAt.Add(time.Hour) },
		"scope":        func(a *model.AddressAllocation) { a.Prefixes = []string{"10.90.0.0/25"} },
		"owner":        func(a *model.AddressAllocation) { a.Owner = "another" },
		"generation":   func(a *model.AddressAllocation) { a.Generation++ },
		"revoke-and-renew": func(a *model.AddressAllocation) {
			a.Renewals++
			a.ExpiresAt = a.ExpiresAt.Add(time.Hour)
			a.Enabled = false
		},
	} {
		next := cloneResources(t, before)
		edit(&next.Addresses[0])
		if addressTransition(before, next) == nil {
			t.Fatal(name)
		}
	}
	next := cloneResources(t, before)
	next.Addresses[0].Renewals++
	next.Addresses[0].ExpiresAt = a.ExpiresAt.Add(time.Hour)
	if err := resourceTransition(before, next); err != nil {
		t.Fatal("valid renewal denied", err)
	}
	next.Schema = 9
	if next.validate() == nil {
		t.Fatal("old reader accepted renewal metadata")
	}
}

func TestDelegationAuthorityAtomicAndNonoverlapping(t *testing.T) {
	g, auth, pool := poolFixture(t)
	in := automaticAddressRequest{ID: security.RandomID(), Pool: pool.Ref, Owner: "consumer", Count: 1, PrefixLengths: map[string]int{"ipv4": 26, "ipv6": 80}, ExpiresAt: time.Now().Add(time.Hour)}
	for range 4 {
		in.ID = security.RandomID()
		r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth)
		if r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		if retry := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth); retry.Code != 200 || retry.Body.String() != r.Body.String() {
			t.Fatal("delegation retry changed prefixes")
		}
	}
	before := model.Digest(g.store.snapshot().Resources)
	in.ID = security.RandomID()
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/automatic", in, auth); r.Code != 409 {
		t.Fatal("exhausted delegation succeeded")
	}
	if model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("partial IPv6 commit on IPv4 exhaustion")
	}
	if err := g.store.snapshot().Resources.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAddressLifecycleActivationRejectsOldReader(t *testing.T) {
	_, gs, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"b": 9})
	g := gs[0]
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	before := model.Digest(g.store.snapshot().Resources)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/lifecycle/activate", map[string]bool{}, auth)
	if r.Code != 409 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("unsafe lifecycle activation", r.Code, r.Body.String())
	}
}

func TestAddressRenewalLeaderChangeAndQuorumLoss(t *testing.T) {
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
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/lifecycle/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", addressRequest{ID: security.RandomID(), Owner: "consumer", RoutingDomain: "mesh", Prefixes: []string{"10.93.0.1/32"}, ExpiresAt: time.Now().Add(time.Hour)}, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var a model.AddressAllocation
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	path := "/api/resources/addresses/" + a.Ref.ID + "/renew"
	in := renewalInput(a)
	r = call(g.ConsoleHandler(), "POST", path, in, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	first := r.Body.String()
	if err := g.plane.transfer(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	r = call(g.ConsoleHandler(), "POST", path, in, auth)
	if r.Code != 200 || r.Body.String() != first {
		t.Fatal("retry after leader change", r.Code, r.Body.String())
	}
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	stop(1)
	in = renewalInput(a)
	r = call(g.ConsoleHandler(), "POST", path, in, auth)
	if r.Code != 200 {
		t.Fatal("one failed voter blocked renewal", r.Body.String())
	}
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	stop(2)
	deadline := time.Now().Add(8 * time.Second)
	for g.cluster.Quorum() == nil && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	before := model.Digest(g.store.snapshot().Resources)
	r = call(g.ConsoleHandler(), "POST", path, renewalInput(a), auth)
	if r.Code == 200 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("minority extended ownership", r.Code)
	}
}

func TestExpiredAddressCannotBeRenewed(t *testing.T) {
	g, auth, _ := poolFixture(t)
	if r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses/lifecycle/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	r := call(g.ConsoleHandler(), "POST", "/api/resources/addresses", addressRequest{ID: security.RandomID(), Owner: "consumer", RoutingDomain: "expired", Prefixes: []string{"10.94.0.1/32"}, ExpiresAt: time.Now().Add(time.Second)}, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var a model.AddressAllocation
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(a.ExpiresAt) + 10*time.Millisecond)
	before := model.Digest(g.store.snapshot().Resources)
	r = call(g.ConsoleHandler(), "POST", "/api/resources/addresses/"+a.Ref.ID+"/renew", renewalInput(a), auth)
	if r.Code != 409 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("expired ownership revived", r.Code)
	}
}
