package network

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type memoryDriver struct {
	objects     map[string]string
	createCount int
	failAt      int
	failRemove  bool
	journal     string
	t           *testing.T
	removed     []string
}

func (d *memoryDriver) Capabilities(context.Context) []Capability {
	return []Capability{{Kind: TUN, Available: true}}
}
func (d *memoryDriver) Validate(Request) error { return nil }
func (d *memoryDriver) Keys(r Request) []string {
	v := []string{}
	for _, x := range r.Resources {
		v = append(v, x.ID)
	}
	return v
}
func (d *memoryDriver) Check(_ context.Context, r Request) error {
	for _, x := range r.Resources {
		if _, ok := d.objects[x.ID]; ok {
			return errors.New("external conflict")
		}
	}
	return nil
}
func (d *memoryDriver) Create(_ context.Context, o Owner, token string, r Resource) error {
	b, err := os.ReadFile(d.journal)
	if err != nil {
		d.t.Fatal(err)
	}
	var l ledger
	if err = json.Unmarshal(b, &l); err != nil {
		d.t.Fatal(err)
	}
	x := l.Entries[ownerKey(o)]
	if x == nil || x.Token != token || x.Attempted < 1 || x.Request.Resources[x.Attempted-1].ID != r.ID {
		d.t.Fatal("mutation before recovery journal")
	}
	d.objects[r.ID] = token
	d.createCount++
	if d.createCount == d.failAt {
		return errors.New("driver failed after applying")
	}
	return nil
}
func (d *memoryDriver) Verify(_ context.Context, _ Owner, token string, r Resource) error {
	if d.objects[r.ID] != token {
		return errors.New("ownership or configuration changed")
	}
	return nil
}
func (d *memoryDriver) Remove(_ context.Context, _ Owner, token string, r Resource) error {
	if d.failRemove {
		return errors.New("cleanup unavailable")
	}
	v, ok := d.objects[r.ID]
	if !ok {
		return nil
	}
	if v != token {
		return errors.New("foreign object retained")
	}
	delete(d.objects, r.ID)
	d.removed = append(d.removed, r.ID)
	return nil
}
func txnFixture(t *testing.T) (*Transactions, *memoryDriver, Request) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	d := &memoryDriver{objects: map[string]string{}, journal: filepath.Join(dir, "ledger.json"), t: t}
	m, err := Open(dir, d, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	r := Request{Owner: Owner{Network: "network", Node: "node", Binding: "binding"}, Revision: "one", Resources: []Resource{{Kind: TUN, ID: "interface", Spec: json.RawMessage(`{}`)}, {Kind: Route, ID: "route", Spec: json.RawMessage(`{}`)}}}
	return m, d, r
}
func txnPlan(t *testing.T, m *Transactions, r Request) Plan {
	t.Helper()
	p, e := m.Plan(context.Background(), r)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func txnApply(t *testing.T, m *Transactions, p Plan) Status {
	t.Helper()
	s, e := m.Apply(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestNetworkTransactionsPreviewConfirmAndOwnership(t *testing.T) {
	m, d, r := txnFixture(t)
	ctx := context.Background()
	p := txnPlan(t, m, r)
	if len(d.objects) != 0 {
		t.Fatal("plan mutated OS")
	}
	tampered := p
	tampered.Request.Revision = "another"
	if _, e := m.Apply(ctx, tampered); e == nil {
		t.Fatal("tampered plan accepted")
	}
	s := txnApply(t, m, p)
	if s.Phase != "pending" || s.ConfirmBefore == nil {
		t.Fatal(s)
	}
	if _, e := m.Apply(ctx, p); e == nil {
		t.Fatal("replayed plan accepted")
	}
	if _, e := m.Confirm(ctx, r.Owner, "wrong"); e == nil {
		t.Fatal("wrong token confirmed")
	}
	if _, e := m.Recover(ctx, Owner{Network: "other", Node: "node", Binding: "binding"}, s.Transaction); e == nil {
		t.Fatal("foreign owner recovered")
	}
	r2 := r
	r2.Owner.Binding = "other"
	if _, e := m.Plan(ctx, r2); e == nil {
		t.Fatal("resource conflict accepted")
	}
	if _, e := m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	m.now = func() time.Time { return time.Now().Add(time.Hour) }
	if e := m.Reconcile(ctx, false); e != nil {
		t.Fatal(e)
	}
	if len(d.objects) != 2 {
		t.Fatal("confirmed resources expired")
	}
	status, e := m.Recover(ctx, r.Owner, s.Transaction)
	if e != nil || status.Phase != "idle" {
		t.Fatal(status, e)
	}
	if strings.Join(d.removed, ",") != "route,interface" {
		t.Fatal("wrong cleanup order", d.removed)
	}
}
func TestNetworkTransactionsFailureAndCrashRecovery(t *testing.T) {
	for _, phase := range []string{"applying", "pending", "recovering", "recovery_failed"} {
		t.Run(phase, func(t *testing.T) {
			m, d, r := txnFixture(t)
			ctx := context.Background()
			s := txnApply(t, m, txnPlan(t, m, r))
			key := ownerKey(r.Owner)
			// The backend remains alive while the process and its in-memory plan key die.
			m.state.Entries[key].Phase = phase
			if e := m.persist(); e != nil {
				t.Fatal(e)
			}
			m.Close()
			restarted, e := Open(filepath.Dir(m.path), d, 30*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer restarted.Close()
			if e = restarted.Reconcile(ctx, true); e != nil {
				t.Fatal(e)
			}
			if len(d.objects) != 0 || len(restarted.List()) != 0 {
				t.Fatal("unconfirmed resources survived startup", s)
			}
		})
	}
	t.Run("partial mutation", func(t *testing.T) {
		m, d, r := txnFixture(t)
		d.failAt = 2
		if _, e := m.Apply(context.Background(), txnPlan(t, m, r)); e == nil {
			t.Fatal("failure hidden")
		}
		if len(d.objects) != 0 || len(m.List()) != 0 || strings.Join(d.removed, ",") != "route,interface" {
			t.Fatal("partial application leaked", d.objects)
		}
	})
}
func TestNetworkTransactionsTimeoutAndExternalChanges(t *testing.T) {
	m, d, r := txnFixture(t)
	ctx := context.Background()
	s := txnApply(t, m, txnPlan(t, m, r))
	d.objects["route"] = "foreign"
	m.now = func() time.Time { return time.Now().Add(time.Hour) }
	if e := m.Reconcile(ctx, false); e == nil {
		t.Fatal("ambiguous deletion succeeded")
	}
	if d.objects["route"] != "foreign" || len(d.objects) != 2 {
		t.Fatal("foreign or dependent interface removed")
	}
	statuses := m.List()
	if len(statuses) != 1 || statuses[0].Phase != "recovery_failed" {
		t.Fatal(statuses)
	}
	d.objects["route"] = s.Transaction
	if e := m.Reconcile(ctx, false); e != nil || len(d.objects) != 0 {
		t.Fatal("retry failed", e)
	}
}
func TestNetworkTransactionsLedgerFailureAndExclusiveWriter(t *testing.T) {
	m, d, r := txnFixture(t)
	ctx := context.Background()
	if other, e := Open(filepath.Dir(m.path), d, 30*time.Second); e == nil {
		other.Close()
		t.Fatal("second writer opened ledger")
	}
	p := txnPlan(t, m, r)
	m.save = func(string, any) error { return errors.New("disk full") }
	if _, e := m.Apply(ctx, p); e == nil {
		t.Fatal("missing durable journal accepted")
	}
	if d.createCount != 0 {
		t.Fatal("OS mutation after journal failure")
	}
}
func TestNetworkTransactionsStalePlansAndDetachedViews(t *testing.T) {
	m, d, r := txnFixture(t)
	ctx := context.Background()
	p := txnPlan(t, m, r)
	r.Resources[0].Spec[0] = '!'
	if string(p.Request.Resources[0].Spec) != "{}" {
		t.Fatal("plan aliases caller")
	}
	s := txnApply(t, m, p)
	s.Owned[0].Spec[0] = '!'
	status, _ := m.Status(ctx, p.Request.Owner)
	if string(status.Owned[0].Spec) != "{}" {
		t.Fatal("status aliases recovery journal")
	}
	if _, e := m.Recover(ctx, p.Request.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Apply(ctx, p); e == nil {
		t.Fatal("old plan accepted after recovery")
	}
	p = txnPlan(t, m, p.Request)
	m.now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, e := m.Apply(ctx, p); e == nil {
		t.Fatal("expired plan accepted")
	}
	d.objects["interface"] = "outside"
	m.now = time.Now
	if _, e := m.Plan(ctx, p.Request); e == nil {
		t.Fatal("external conflict accepted")
	}
}
func TestNetworkTransactionsConfirmedRestartNeverReplaysOSWrites(t *testing.T) {
	m, d, r := txnFixture(t)
	ctx := context.Background()
	s := txnApply(t, m, txnPlan(t, m, r))
	if _, e := m.Confirm(ctx, r.Owner, s.Transaction); e != nil {
		t.Fatal(e)
	}
	m.Close()
	delete(d.objects, "route")
	restarted, e := Open(filepath.Dir(m.path), d, 30*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close()
	if e = restarted.Reconcile(ctx, true); e == nil {
		t.Fatal("missing confirmed resource not reported")
	}
	if d.createCount != 2 || len(d.objects) != 1 {
		t.Fatal("blindly recreated system config")
	}
}

type quiescingMemory struct {
	*memoryDriver
	blocked bool
	fail    bool
	calls   int
}

func (d *quiescingMemory) Quiesce(_ context.Context, o Owner, token string, attempted []Resource) error {
	d.calls++
	b, err := os.ReadFile(d.journal)
	if err != nil {
		return err
	}
	var disk ledger
	if err = json.Unmarshal(b, &disk); err != nil {
		return err
	}
	record := disk.Entries[ownerKey(o)]
	if record == nil || record.Token != token || record.Phase != "recovering" || record.Attempted != len(attempted) {
		d.t.Fatal("gate closed before recovery journal")
	}
	if d.fail {
		return errors.New("traffic gate changed externally")
	}
	d.blocked = true
	return nil
}
func (d *quiescingMemory) Remove(ctx context.Context, o Owner, token string, r Resource) error {
	if !d.blocked {
		d.t.Fatal("resource removed before blocking new flows")
	}
	return d.memoryDriver.Remove(ctx, o, token, r)
}
func TestRecoveryQuiescesBeforeRemovingDependenciesAndSurvivesRestart(t *testing.T) {
	m, base, r := txnFixture(t)
	d := &quiescingMemory{memoryDriver: base}
	m.driver = d
	s := txnApply(t, m, txnPlan(t, m, r))
	d.fail = true
	if _, err := m.Recover(context.Background(), r.Owner, s.Transaction); err == nil {
		t.Fatal("ambiguous gate accepted")
	}
	if len(base.objects) != 2 || len(base.removed) != 0 {
		t.Fatal("dependencies removed after gate failure")
	}
	m.Close()
	resumed, err := Open(filepath.Dir(base.journal), d, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	d.fail = false
	if err = resumed.Reconcile(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(base.objects) != 0 || len(base.removed) != 2 || base.removed[0] != "route" || base.removed[1] != "interface" || d.calls != 2 {
		t.Fatal("incomplete or unordered resumed recovery", base.removed, d.calls)
	}
}
