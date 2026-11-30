// BoundedLease is a process-local lifetime primitive, not an authorization decision.
package security

import (
	"errors"
	"sync"
	"time"
)

// Lease is deliberately process-local: a restart cannot extend an old lease.
// Its monotonic deadline protects against wall clock rollback during runtime.
type BoundedLease struct {
	mu       sync.RWMutex
	deadline time.Time
	notAfter time.Time
	revision uint64
}

func (l *BoundedLease) Confirm(revision uint64, issued, expires, now time.Time, maximum time.Duration) error {
	remaining := expires.Sub(now)
	if maximum <= 0 || issued.After(now.Add(5*time.Second)) || !expires.After(issued) || expires.Sub(issued) > maximum || remaining <= 0 || remaining > maximum {
		return errors.New("invalid authorization lease")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if revision < l.revision {
		return errors.New("authorization revision moved backwards")
	}
	l.revision = revision
	deadline := now.Add(remaining)
	if !l.deadline.IsZero() && !expires.After(l.notAfter) && deadline.After(l.deadline) {
		deadline = l.deadline
	}
	l.notAfter = expires
	l.deadline = deadline
	return nil
}

func (l *BoundedLease) Valid(now time.Time) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return !l.deadline.IsZero() && now.Before(l.deadline) && now.Before(l.notAfter)
}
func (l *BoundedLease) Until() time.Time { l.mu.RLock(); defer l.mu.RUnlock(); return l.notAfter }
func (l *BoundedLease) Revoke() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.deadline = time.Time{}
	l.notAfter = time.Time{}
}

// Remaining respects both the monotonic runtime deadline and signed wall-clock
// expiry. Derivative kernel leases must not outlive either of them.
func (l *BoundedLease) Remaining(now time.Time) time.Duration {
	l.mu.RLock()
	defer l.mu.RUnlock()
	remaining := min(l.deadline.Sub(now), l.notAfter.Sub(now))
	return max(remaining, 0)
}
