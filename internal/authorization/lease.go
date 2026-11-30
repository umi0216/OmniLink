// Package authorization defines the lifetime of previously confirmed policy.
package authorization

import "stunturn/internal/security"

// Lease uses the shared monotonic deadline primitive. Authority resolution and
// policy decisions remain in the application/control boundary.
type Lease = security.BoundedLease
