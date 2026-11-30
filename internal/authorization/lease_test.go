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
