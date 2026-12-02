// Package pathquality records bounded local observations. It makes no claims
// about authorization and never writes routing, firewall or consensus state.
package pathquality

import (
	"errors"
	"math"
	"sync"
	"time"
)

type Config struct {
	Enabled            bool `json:"enabled"`
	HoldSeconds        int  `json:"hold_seconds,omitempty"`
	ImprovementPercent int  `json:"improvement_percent,omitempty"`
	MetricCostMS       int  `json:"metric_cost_ms,omitempty"`
	FailureCostMS      int  `json:"failure_cost_ms,omitempty"`
	StaleSeconds       int  `json:"stale_seconds,omitempty"`
}

func (c Config) Normalized() Config {
	if c.HoldSeconds == 0 {
		c.HoldSeconds = 30
	}
	if c.ImprovementPercent == 0 {
		c.ImprovementPercent = 20
	}
	if c.MetricCostMS == 0 {
		c.MetricCostMS = 1
	}
	if c.FailureCostMS == 0 {
		c.FailureCostMS = 1000
	}
	if c.StaleSeconds == 0 {
		c.StaleSeconds = 45
	}
	return c
}
func (c Config) Validate() error {
	c = c.Normalized()
	if c.HoldSeconds < 5 || c.HoldSeconds > 3600 || c.ImprovementPercent < 5 || c.ImprovementPercent > 90 || c.MetricCostMS < 1 || c.MetricCostMS > 10000 || c.FailureCostMS < 1 || c.FailureCostMS > 60000 || c.StaleSeconds < 20 || c.StaleSeconds > 300 {
		return errors.New("invalid bounded path selection policy")
	}
	return nil
}

type Snapshot struct {
	Samples      int       `json:"samples"`
	RTTMS        float64   `json:"rtt_ms"`
	FailureRatio float64   `json:"probe_failure_ratio"`
	Updated      time.Time `json:"updated"`
	Ready        bool      `json:"ready"`
}

func (s Snapshot) Score(metric int, c Config) float64 {
	c = c.Normalized()
	return s.RTTMS + s.FailureRatio*float64(c.FailureCostMS) + float64(metric*c.MetricCostMS)
}

// A History belongs to one physical session attempt, not merely a reusable rule
// ID. Delayed observations from a retired connection cannot poison its successor.
type observation struct {
	rtt     float64
	success bool
	at      time.Time
}
type History struct {
	mu          sync.Mutex
	results     [16]observation
	next, count int
	updated     time.Time
}

func (h *History) Record(rtt time.Duration, success bool, now time.Time) {
	if h == nil || now.IsZero() || success && (rtt <= 0 || rtt > time.Minute) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.updated.IsZero() && !now.After(h.updated) {
		return
	}
	if h.count < len(h.results) {
		h.count++
	}
	h.results[h.next] = observation{float64(rtt) / float64(time.Millisecond), success, now}
	h.next = (h.next + 1) % len(h.results)
	h.updated = now
}
func (h *History) Snapshot(now time.Time, c Config) Snapshot {
	c = c.Normalized()
	if h == nil {
		return Snapshot{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := Snapshot{Updated: h.updated}
	successes, failures := 0, 0
	for i := 0; i < h.count; i++ {
		v := h.results[(h.next-h.count+i+len(h.results))%len(h.results)]
		if v.at.After(now) || now.Sub(v.at) > time.Duration(c.StaleSeconds)*time.Second {
			continue
		}
		s.Samples++
		if !v.success {
			failures++
		} else {
			if successes == 0 {
				s.RTTMS = v.rtt
			} else {
				s.RTTMS = 0.75*s.RTTMS + 0.25*v.rtt
			}
			successes++
		}
	}
	if s.Samples > 0 {
		s.FailureRatio = float64(failures) / float64(s.Samples)
	}
	s.Ready = successes > 0 && s.Samples >= 3 && !h.updated.After(now) && !math.IsNaN(s.RTTMS)
	return s
}
