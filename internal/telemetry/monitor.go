// Package telemetry keeps bounded, node-local performance samples in memory.
package telemetry

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const Interval = 5 * time.Second
const Capacity = 720

type Business struct {
	Requests  uint64   `json:"requests"`
	Active    int      `json:"active"`
	Online    int      `json:"online"`
	LatencyMS *float64 `json:"latency_ms"`
}
type Traffic struct {
	RX     uint64   `json:"rx_bytes"`
	TX     uint64   `json:"tx_bytes"`
	RXRate *float64 `json:"rx_bps"`
	TXRate *float64 `json:"tx_bps"`
}
type Sample struct {
	At               time.Time          `json:"at"`
	CPU              *float64           `json:"cpu_percent"`
	Memory           *float64           `json:"memory_percent"`
	MemoryTotal      uint64             `json:"memory_total"`
	MemoryAvailable  uint64             `json:"memory_available"`
	Uptime           *float64           `json:"uptime_seconds"`
	DefaultInterface string             `json:"default_interface"`
	Network          map[string]Traffic `json:"network"`
	Business         Business           `json:"business"`
	RPS              *float64           `json:"rps"`
}
type raw struct {
	sample      Sample
	total, idle uint64
	cpuOK       bool
}
type Monitor struct {
	mu       sync.Mutex
	history  []Sample
	previous *raw
	read     func() raw
}

func New() *Monitor { return &Monitor{read: readProc} }
func (m *Monitor) Run(ctx context.Context, business func() Business) {
	m.Collect(time.Now(), business())
	ticker := time.NewTicker(Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case at := <-ticker.C:
			m.Collect(at, business())
		}
	}
}
func delta(current, previous uint64, seconds float64) *float64 {
	if current < previous || seconds <= 0 {
		return nil
	}
	value := float64(current-previous) / seconds
	return &value
}
func (m *Monitor) Collect(at time.Time, b Business) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.read()
	r.sample.At = at.UTC()
	r.sample.Business = b
	if p := m.previous; p != nil {
		elapsed := at.Sub(p.sample.At).Seconds()
		if r.cpuOK && p.cpuOK && r.total > p.total && r.idle >= p.idle && r.idle-p.idle <= r.total-p.total {
			v := 100 * (1 - float64(r.idle-p.idle)/float64(r.total-p.total))
			r.sample.CPU = &v
		}
		r.sample.RPS = delta(b.Requests, p.sample.Business.Requests, elapsed)
		for name, n := range r.sample.Network {
			if old, ok := p.sample.Network[name]; ok {
				n.RXRate = delta(n.RX, old.RX, elapsed)
				n.TXRate = delta(n.TX, old.TX, elapsed)
				r.sample.Network[name] = n
			}
		}
	}
	m.previous = &r
	if len(m.history) == Capacity {
		copy(m.history, m.history[1:])
		m.history = m.history[:Capacity-1]
	}
	m.history = append(m.history, r.sample)
}

// Samples are immutable after collection; callers must not modify them.
func (m *Monitor) History() []Sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Sample{}, m.history...)
}
func readProc() raw {
	r := raw{sample: Sample{Network: map[string]Traffic{}}}
	if b, e := os.ReadFile("/proc/stat"); e == nil {
		r.total, r.idle, r.cpuOK = parseCPU(string(b))
	}
	if b, e := os.ReadFile("/proc/meminfo"); e == nil {
		r.sample.MemoryTotal, r.sample.MemoryAvailable, r.sample.Memory = parseMemory(string(b))
	}
	if b, e := os.ReadFile("/proc/net/dev"); e == nil {
		r.sample.Network = parseNetwork(string(b))
	}
	if b, e := os.ReadFile("/proc/uptime"); e == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, e := strconv.ParseFloat(f[0], 64); e == nil {
				r.sample.Uptime = &v
			}
		}
	}
	if b, e := os.ReadFile("/proc/net/route"); e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) > 3 && f[1] == "00000000" {
				flags, _ := strconv.ParseUint(f[3], 16, 32)
				if flags&1 != 0 {
					r.sample.DefaultInterface = f[0]
					break
				}
			}
		}
	}
	return r
}
func parseCPU(text string) (uint64, uint64, bool) {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var total, idle uint64
		// guest and guest_nice are already included in user/nice; count only first 8.
		for i := 1; i < len(f) && i <= 8; i++ {
			v, e := strconv.ParseUint(f[i], 10, 64)
			if e != nil {
				return 0, 0, false
			}
			total += v
			if i == 4 || i == 5 {
				idle += v
			}
		}
		return total, idle, true
	}
	return 0, 0, false
}
func parseMemory(text string) (uint64, uint64, *float64) {
	values := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			v, e := strconv.ParseUint(f[1], 10, 64)
			if e == nil {
				values[strings.TrimSuffix(f[0], ":")] = v * 1024
			}
		}
	}
	total, available := values["MemTotal"], values["MemAvailable"]
	_, ok := values["MemAvailable"]
	if total == 0 || !ok || available > total {
		return total, available, nil
	}
	used := 100 * float64(total-available) / float64(total)
	return total, available, &used
}
func parseNetwork(text string) map[string]Traffic {
	result := map[string]Traffic{}
	for _, line := range strings.Split(text, "\n") {
		name, data, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(data)
		if len(f) < 16 {
			continue
		}
		rx, e1 := strconv.ParseUint(f[0], 10, 64)
		tx, e2 := strconv.ParseUint(f[8], 10, 64)
		if e1 == nil && e2 == nil {
			result[strings.TrimSpace(name)] = Traffic{RX: rx, TX: tx}
		}
	}
	return result
}
