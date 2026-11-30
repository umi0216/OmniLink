//go:build linux

package network

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func selectionRequest(t *testing.T) Request {
	r := sourceCaptureRequest(t)
	r.Selection = &SelectionSpec{Priority: 20700, Capacity: 4}
	for i, family := range []string{"ipv4", "ipv6"} {
		r.Resources = append(r.Resources, resourceSpec(t, Rule, "service-"+family, RuleSpec{BypassService: true, Family: family, Table: 254, Priority: 20600 + i}))
	}
	return r
}

type selectionMemoryDriver struct {
	*memoryDriver
	failSelection bool
}

func (d *selectionMemoryDriver) CheckSelection(_ context.Context, r Resource) error {
	if _, exists := d.objects[r.ID]; exists {
		return errors.New("external selector")
	}
	return nil
}

func (d *selectionMemoryDriver) Create(ctx context.Context, o Owner, token string, r Resource) error {
	if !strings.HasPrefix(r.ID, "selection-") {
		return d.memoryDriver.Create(ctx, o, token, r)
	}
	b, e := os.ReadFile(d.journal)
	if e != nil {
		return e
	}
	var state ledger
	if e = json.Unmarshal(b, &state); e != nil {
		return e
	}
	x := state.Entries[ownerKey(o)]
	if x == nil {
		d.t.Fatal("missing selection journal")
	}
	entry, ok := x.Selections[strings.TrimPrefix(r.ID, "selection-")]
	if !ok || entry.Applied || x.Token != token {
		d.t.Fatal("selection mutated before write-ahead intent")
	}
	d.objects[r.ID] = token
	if d.failSelection {
		return errors.New("failed after selection create")
	}
	return nil
}

func TestSelectionAdmissionExpiryAndRestart(t *testing.T) {
	m, d, _ := txnFixture(t)
	driver := &selectionMemoryDriver{memoryDriver: d}
	m.driver = driver
	r := selectionRequest(t)
	if err := (&Linux{uid: 165535, nft: "nft"}).Validate(r); err != nil {
		t.Fatal(err)
	}
	s := txnApply(t, m, txnPlan(t, m, r))
	ctx := context.Background()
	req := SelectRequest{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Addresses: []AddressSelection{{"203.0.113.7", time.Now().Add(time.Minute)}}}
	if _, err := m.Select(ctx, req); err == nil {
		t.Fatal("selection on unconfirmed intent")
	}
	if _, err := m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	got, err := m.Select(ctx, req)
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	if len(m.List()[0].Selected) != 1 {
		t.Fatal("selection missing from status")
	}
	for _, ip := range []string{"::ffff:192.0.2.1", "127.0.0.1", "224.0.0.1", "fe80::1", "203.0.113.7/32"} {
		bad := req
		bad.Addresses = []AddressSelection{{ip, time.Now().Add(time.Minute)}}
		if _, err = m.Select(ctx, bad); err == nil {
			t.Fatal("unsafe selector", ip)
		}
	}
	bad := req
	bad.Addresses = []AddressSelection{{"203.0.113.8", time.Now().Add(MaxSelectionLease + time.Minute)}}
	if _, err = m.Select(ctx, bad); err == nil {
		t.Fatal("unbounded lifetime")
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	m2, err := Open(strings.TrimSuffix(m.path, "/ledger.json"), driver, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if err = m2.Reconcile(ctx, true); err != nil {
		t.Fatal(err)
	}
	if len(m2.List()[0].Selected) != 1 {
		t.Fatal("active selector lost across helper restart")
	}
	m2.now = func() time.Time { return req.Addresses[0].Until.Add(time.Second) }
	if err = m2.Reconcile(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(m2.List()[0].Selected) != 0 || len(d.objects) != len(r.Resources) {
		t.Fatal("expired selector or fixed source fallback mishandled")
	}
	if _, err = m2.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
}

func TestSelectionPartialMutationAndForeignRuleRecovery(t *testing.T) {
	m, d, _ := txnFixture(t)
	driver := &selectionMemoryDriver{memoryDriver: d, failSelection: true}
	m.driver = driver
	r := selectionRequest(t)
	s := txnApply(t, m, txnPlan(t, m, r))
	ctx := context.Background()
	if _, err := m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	req := SelectRequest{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Addresses: []AddressSelection{{"203.0.113.7", time.Now().Add(time.Minute)}}}
	if _, err := m.Select(ctx, req); err == nil {
		t.Fatal("partial selection accepted")
	}
	if err := m.Reconcile(ctx, true); err != nil {
		t.Fatal(err)
	}
	if len(d.objects) != len(r.Resources) {
		t.Fatal("partial mutation leaked")
	}
	driver.failSelection = false
	if _, err := m.Select(ctx, req); err != nil {
		t.Fatal(err)
	}
	d.objects["selection-203.0.113.7"] = "foreign"
	if _, err := m.Recover(ctx, r.Owner, s.Transaction); err == nil {
		t.Fatal("foreign rule removed")
	}
	if len(d.objects) != len(r.Resources)+1 {
		t.Fatal("dependencies removed underneath foreign rule")
	}
	d.objects["selection-203.0.113.7"] = s.Transaction
	if _, err := m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
}

func TestSelectionBudgetAndPacketScope(t *testing.T) {
	m, d, _ := txnFixture(t)
	m.driver = &selectionMemoryDriver{memoryDriver: d}
	r := selectionRequest(t)
	r.Selection.Capacity = 1
	g, _ := DecodeGuard(r.Resources[1])
	g.PublicOnly = true
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	s := txnApply(t, m, txnPlan(t, m, r))
	ctx := context.Background()
	if _, err := m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	req := SelectRequest{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Addresses: []AddressSelection{{"10.0.0.1", time.Now().Add(time.Minute)}}}
	if _, err := m.Select(ctx, req); err == nil {
		t.Fatal("private target expands public-only authority")
	}
	req.Addresses[0].Address = "1.1.1.1"
	if _, err := m.Select(ctx, req); err != nil {
		t.Fatal(err)
	}
	req.Addresses[0].Address = "8.8.8.8"
	if _, err := m.Select(ctx, req); err == nil {
		t.Fatal("capacity exceeded")
	}
	if len(m.List()[0].Selected) != 1 {
		t.Fatal("capacity refusal mutated active selection")
	}
}
