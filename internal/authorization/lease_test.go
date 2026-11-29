package authorization

import (
	"testing"
	"time"
)

func TestBoundedLeaseAndRevision(t *testing.T) {
	var lease Lease
	now := time.Now()
	if lease.Valid(now) {
		t.Fatal("empty lease valid")
	}
	if err := lease.Confirm(4, now, now.Add(time.Minute), now, time.Minute); err != nil {
		t.Fatal(err)
	}
	if !lease.Valid(now.Add(59*time.Second)) || lease.Valid(now.Add(time.Minute)) {
		t.Fatal("incorrect expiry")
	}
	if err := lease.Confirm(3, now, now.Add(time.Minute), now, time.Minute); err == nil {
		t.Fatal("older policy renewed")
	}
	if err := lease.Confirm(4, now, now.Add(2*time.Minute), now, time.Minute); err == nil {
		t.Fatal("extended beyond maximum")
	}
	lease.Revoke()
	if lease.Valid(now) {
		t.Fatal("revoked lease valid")
	}
}

func TestDerivativeLeaseUsesEarliestDeadline(t *testing.T) {
	now := time.Now()
	l := Lease{deadline: now.Add(2 * time.Second), notAfter: now.Add(time.Minute)}
	if l.Remaining(now) != 2*time.Second {
		t.Fatal("ignored monotonic deadline")
	}
	l.notAfter = now.Add(time.Second)
	if l.Remaining(now) != time.Second {
		t.Fatal("ignored signed expiry")
	}
	if l.Remaining(now.Add(3*time.Second)) != 0 {
		t.Fatal("negative or revived lease")
	}
	l.Revoke()
	if l.Remaining(now) != 0 {
		t.Fatal("revoked lease")
	}
}
