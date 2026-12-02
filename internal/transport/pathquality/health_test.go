package pathquality

import (
	"testing"
	"time"
)

func TestBoundedHistoryStaleSamplesAndCost(t *testing.T) {
	var h History
	c := Config{}.Normalized()
	now := time.Now()
	for i := range 40 {
		h.Record(10*time.Millisecond, i%2 == 0, now.Add(time.Duration(i)*time.Second))
	}
	s := h.Snapshot(now.Add(40*time.Second), c)
	if s.Samples != 16 || s.FailureRatio != 0.5 || s.RTTMS != 10 || !s.Ready || s.Score(20, c) != 530 {
		t.Fatal(s)
	}
	h.Record(time.Second, true, now) // A delayed probe must not overwrite newer data.
	if h.Snapshot(now.Add(40*time.Second), c) != s {
		t.Fatal("old observation accepted")
	}
	if h.Snapshot(now.Add(100*time.Second), c).Ready {
		t.Fatal("stale history selected")
	}
	if h.Snapshot(now, c).Ready {
		t.Fatal("future sample selected")
	}
	for i := range 16 {
		h.Record(10*time.Millisecond, true, now.Add(time.Duration(41+i)*time.Second))
	}
	if h.Snapshot(now.Add(57*time.Second), c).FailureRatio != 0 {
		t.Fatal("history did not age out")
	}
}

func TestQualityRequiresMultipleValidObservations(t *testing.T) {
	c := Config{}.Normalized()
	var h History
	now := time.Now()
	h.Record(0, true, now)
	h.Record(2*time.Minute, true, now)
	if h.Snapshot(now, c).Samples != 0 {
		t.Fatal("invalid RTT accepted")
	}
	h.Record(time.Millisecond, true, now)
	if h.Snapshot(now, c).Ready {
		t.Fatal("single probe enabled promotion")
	}
	for _, c := range []Config{{HoldSeconds: -1}, {ImprovementPercent: 99}, {StaleSeconds: 1}, {MetricCostMS: -1}, {FailureCostMS: 60001}} {
		if c.Validate() == nil {
			t.Fatal(c)
		}
	}
}
