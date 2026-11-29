package network

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// Transaction safety does not depend on nft availability or a live controller.
type leaseTestDriver struct {
	calls int
	fail  bool
}

func (d *leaseTestDriver) Capabilities(context.Context) []Capability             { return nil }
func (d *leaseTestDriver) Validate(Request) error                                { return nil }
func (d *leaseTestDriver) Keys(Request) []string                                 { return []string{"guard"} }
func (d *leaseTestDriver) Check(context.Context, Request) error                  { return nil }
func (d *leaseTestDriver) Create(context.Context, Owner, string, Resource) error { return nil }
func (d *leaseTestDriver) Verify(context.Context, Owner, string, Resource) error {
	if d.fail {
		return errors.New("external modification")
	}
	return nil
}
func (d *leaseTestDriver) Remove(context.Context, Owner, string, Resource) error { return nil }
func (d *leaseTestDriver) RenewGuard(context.Context, Owner, string, Resource, time.Time) error {
	d.calls++
	return nil
}
func TestGuardLeaseRejectsReplayAndInvalidLifetime(t *testing.T) {
	d := &leaseTestDriver{}
	m, e := Open(filepath.Join(t.TempDir(), "state"), d, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	ctx := context.Background()
	r := Request{KernelGuard: true, Owner: Owner{"n", "a", "b"}, Revision: "1", Resources: []Resource{{Kind: Firewall, ID: "guard", Spec: json.RawMessage(`{}`)}}}
	s := txnApply(t, m, txnPlan(t, m, r))
	good := GuardLease{TransactionRef: TransactionRef{r.Owner, s.Transaction}, Until: time.Now().Add(10 * time.Second)}
	if e = m.Renew(ctx, good); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*GuardLease){func(v *GuardLease) { v.Transaction = "stale" }, func(v *GuardLease) { v.Owner.Node = "other" }, func(v *GuardLease) { v.Until = time.Now().Add(time.Hour) }, func(v *GuardLease) { v.Until = time.Now().Add(-time.Second) }} {
		bad := good
		mutate(&bad)
		if m.Renew(ctx, bad) == nil {
			t.Fatal("unsafe renewal")
		}
	}
	d.fail = true
	if m.Renew(ctx, good) == nil {
		t.Fatal("modified resource renewed")
	}
	d.fail = false
	if d.calls != 1 {
		t.Fatal("rejected lease reached kernel")
	}
	if _, e = m.Recover(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	if m.Renew(ctx, good) == nil {
		t.Fatal("removed transaction replayed")
	}
}
