package pathquality

import (
	"testing"
	"time"
)

func TestRetryBackoffIsBoundedAndResettable(t *testing.T) {
	var b Backoff
	for i := range 100 {
		base := 3 * time.Second << min(i, 4)
		if base > 45*time.Second {
			base = 45 * time.Second
		}
		d := b.Failure()
		if d < base*4/5 || d > base*6/5 {
			t.Fatal(i, d)
		}
	}
	b.Reset()
	if d := b.Failure(); d < 2400*time.Millisecond || d > 3600*time.Millisecond {
		t.Fatal(d)
	}
}
