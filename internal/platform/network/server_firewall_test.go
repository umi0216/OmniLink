package network

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type memoryServerFirewall struct {
	current            ServerFirewallVersion
	foreign, failAfter bool
	writes             int
	verifyHook         func()
}

func (d *memoryServerFirewall) Verify(_ context.Context, v ServerFirewallVersion) error {
	if d.verifyHook != nil {
		d.verifyHook()
	}
	if d.foreign {
		return errors.New("foreign table")
	}
	if !v.Policy.Enabled && !d.current.Policy.Enabled {
		return nil
	}
	if !reflect.DeepEqual(d.current, v) {
		return errors.New("version mismatch")
	}
	return nil
}
func (d *memoryServerFirewall) Check(ctx context.Context, a, b ServerFirewallVersion) error {
	return d.Verify(ctx, a)
}
func (d *memoryServerFirewall) Replace(ctx context.Context, a, b ServerFirewallVersion) error {
	if e := d.Verify(ctx, a); e != nil {
		return e
	}
	d.current = b
	d.writes++
	if d.failAfter {
		d.failAfter = false
		return errors.New("lost completion")
	}
	return nil
}
func (d *memoryServerFirewall) Restore(ctx context.Context, a, b ServerFirewallVersion) error {
	if d.Verify(ctx, a) == nil {
		return nil
	}
	if d.foreign {
		return errors.New("foreign table")
	}
	if !d.current.Policy.Enabled {
		d.current = a
		d.writes++
		return nil
	}
	return d.Replace(ctx, b, a)
}
func serverPolicy() ServerFirewallPolicy {
	p := defaultServerFirewall()
	p.Enabled = true
	p.Input = "drop"
	p.Rules = []ServerFirewallRule{{ID: "web", Enabled: true, Direction: "input", Family: "any", Protocol: "tcp", Ports: []string{"443", "8000-8100"}, Action: "accept"}}
	return p
}
func serverTrial(t *testing.T, m *ServerFirewallManager, p ServerFirewallPolicy) ServerFirewallStatus {
	t.Helper()
	ctx := context.Background()
	plan, e := m.Plan(ctx, ServerFirewallDraft{Revision: m.Status(ctx).Revision, Policy: p})
	if e != nil {
		t.Fatal(e)
	}
	s, e := m.Apply(ctx, plan)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestServerFirewallUpdateRollbackAndRestart(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "ledger")
	d := &memoryServerFirewall{}
	m, e := OpenServerFirewall(dir, d, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	m.now = func() time.Time { return now }
	s := serverTrial(t, m, serverPolicy())
	if s.Pending == nil {
		t.Fatal("trial missing")
	}
	token := s.Pending.Next.Token
	if _, e = m.Confirm(ctx, "wrong"); e == nil {
		t.Fatal("wrong confirmation accepted")
	}
	if _, e = m.Confirm(ctx, token); e != nil {
		t.Fatal(e)
	}
	if m.Status(ctx).Pending != nil {
		t.Fatal("confirmed transaction retained")
	}
	committed := d.current
	modified := serverPolicy()
	modified.Rules[0].Action = "drop"
	s = serverTrial(t, m, modified)
	now = now.Add(2 * time.Second)
	if _, e = m.Confirm(ctx, s.Pending.Next.Token); e == nil {
		t.Fatal("late confirmation accepted")
	}
	if !reflect.DeepEqual(d.current, committed) || m.Status(ctx).Pending != nil {
		t.Fatal("previous policy not restored")
	}
	s = serverTrial(t, m, modified)
	m.Close() // Simulate a crash during the trial.
	m, e = OpenServerFirewall(dir, d, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Reconcile(ctx, true); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(d.current, committed) {
		t.Fatal("interrupted trial survived restart")
	}
	// Confirmed policy survives host reboot (kernel table absent).
	m.Close()
	d.current = ServerFirewallVersion{}
	m, e = OpenServerFirewall(dir, d, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Reconcile(ctx, true); e != nil || !reflect.DeepEqual(d.current, committed) {
		t.Fatal("confirmed reboot restoration failed", e)
	}
	disabled := serverPolicy()
	disabled.Enabled = false
	s = serverTrial(t, m, disabled)
	if d.current.Policy.Enabled {
		t.Fatal("trial disable not applied")
	}
	if _, e = m.Rollback(ctx, s.Pending.Next.Token); e != nil || !reflect.DeepEqual(d.current, committed) {
		t.Fatal("disable rollback lost policy", e)
	}
	s = serverTrial(t, m, modified)
	if _, e = m.Confirm(ctx, s.Pending.Next.Token); e != nil {
		t.Fatal(e)
	}
	if d.current.Policy.Rules[0].Action != "drop" {
		t.Fatal("replacement not committed")
	}
}
func TestServerFirewallPlanAndJournalSafety(t *testing.T) {
	ctx := context.Background()
	d := &memoryServerFirewall{}
	m, e := OpenServerFirewall(filepath.Join(t.TempDir(), "ledger"), d, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	p, e := m.Plan(ctx, ServerFirewallDraft{Policy: serverPolicy()})
	if e != nil {
		t.Fatal(e)
	}
	changed := p
	changed.Policy.Input = "accept"
	if _, e = m.Apply(ctx, changed); e == nil {
		t.Fatal("tampered policy accepted")
	}
	originalSave := m.save
	m.save = func(string, any) error { return errors.New("disk unavailable") }
	if _, e = m.Apply(ctx, p); e == nil || d.writes != 0 {
		t.Fatal("kernel changed before journal durability")
	}
	m.save = originalSave
	d.failAfter = true
	s, e := m.Apply(ctx, p)
	if e == nil || s.Pending != nil || d.current.Policy.Enabled {
		t.Fatal("uncertain commit not rolled back", s, e)
	}
	if _, e = m.Apply(ctx, p); e == nil {
		t.Fatal("stale plan accepted")
	}
	s = serverTrial(t, m, serverPolicy())
	token := s.Pending.Next.Token
	m.save = func(string, any) error { return errors.New("disk full") }
	if _, e = m.Confirm(ctx, token); e == nil {
		t.Fatal("failed confirmation persisted")
	}
	m.save = originalSave
	if m.Status(ctx).Pending == nil {
		t.Fatal("failed confirm lost rollback intent")
	}
	d.foreign = true
	if _, e = m.Rollback(ctx, token); e == nil {
		t.Fatal("foreign table overwritten")
	}
	if m.Status(ctx).Pending == nil {
		t.Fatal("foreign conflict lost recovery journal")
	}
	d.foreign = false
	if _, e = m.Rollback(ctx, token); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Rollback(ctx, token); e != nil {
		t.Fatal("rollback retry failed", e)
	}
	s = serverTrial(t, m, serverPolicy())
	s.Pending.Next.Policy.Input = "accept"
	if m.Status(ctx).Pending.Next.Policy.Input != "drop" {
		t.Fatal("caller mutated journal through status")
	}
}
func TestServerFirewallValidation(t *testing.T) {
	for _, change := range []func(*ServerFirewallPolicy){
		func(p *ServerFirewallPolicy) { p.Input = "flush" },
		func(p *ServerFirewallPolicy) { p.Rules[0].Ports = []string{"0"} },
		func(p *ServerFirewallPolicy) { p.Rules[0].Ports = []string{"80", "79-81"} },
		func(p *ServerFirewallPolicy) { p.Rules[0].Source = "192.0.2.0/24" },
		func(p *ServerFirewallPolicy) { p.Rules[0].Family = "ipv4"; p.Rules[0].Source = "192.0.2.3/24" },
		func(p *ServerFirewallPolicy) { p.Rules[0].Family = "ipv6"; p.Rules[0].Source = "192.0.2.0/24" },
		func(p *ServerFirewallPolicy) { p.Rules[0].InInterface = "eth0;id" },
		func(p *ServerFirewallPolicy) { p.Rules[0].OutInterface = "eth0" },
		func(p *ServerFirewallPolicy) { p.Rules = append(p.Rules, p.Rules[0]) },
		func(p *ServerFirewallPolicy) { p.Rules[0].Protocol = "icmp" },
	} {
		p := serverPolicy()
		change(&p)
		if ValidateServerFirewall(p) == nil {
			t.Fatal("invalid policy accepted", p)
		}
	}
	p := serverPolicy()
	p.Rules[0].Family = "ipv6"
	p.Rules[0].Source = "2001:db8::/32"
	if e := ValidateServerFirewall(p); e != nil {
		t.Fatal(e)
	}
}

func TestServerFirewallConfirmInspectionDeadline(t *testing.T) {
	ctx := context.Background()
	d := &memoryServerFirewall{}
	m, e := OpenServerFirewall(filepath.Join(t.TempDir(), "ledger"), d, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	now := time.Now()
	m.now = func() time.Time { return now }
	s := serverTrial(t, m, serverPolicy())
	d.verifyHook = func() { now = now.Add(2 * time.Second); d.verifyHook = nil }
	if _, e = m.Confirm(ctx, s.Pending.Next.Token); e == nil {
		t.Fatal("expired kernel inspection confirmed")
	}
	if s = m.Status(ctx); s.Pending != nil || s.Policy.Enabled || d.current.Policy.Enabled {
		t.Fatal("expired trial not reverted")
	}
}
