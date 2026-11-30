package security

import (
	"testing"
	"time"
)

func TestDerivativeLeaseUsesEarliestDeadline(t *testing.T) {
	now := time.Now()
	l := BoundedLease{deadline: now.Add(2 * time.Second), notAfter: now.Add(time.Minute)}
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
