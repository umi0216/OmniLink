package pathquality

import (
	"math/rand/v2"
	"time"
)

// Backoff is owned by one retry loop. Jitter prevents peers from retrying in
// lockstep; it never changes a forced path policy or extends authorization.
type Backoff struct{ failures uint }

func (b *Backoff) Reset() { b.failures = 0 }
func (b *Backoff) Failure() time.Duration {
	n := b.failures
	if n > 4 {
		n = 4
	}
	base := min(3*time.Second<<n, 45*time.Second)
	if b.failures < 5 {
		b.failures++
	}
	return base*4/5 + time.Duration(rand.Int64N(int64(base*2/5)+1))
}
