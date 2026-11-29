package telemetry

import (
	"testing"
	"time"
)

func TestProcParsingAndUnknownValues(t *testing.T) {
	total, idle, ok := parseCPU("cpu 10 20 30 40 5 6 7 8 100 200\ncpu0 1 2 3 4")
	if !ok || total != 126 || idle != 45 {
		t.Fatalf("guest double-count or idle error: %d %d", total, idle)
	}
	if _, _, ok := parseCPU("cpu broken 2 3 4"); ok {
		t.Fatal("malformed CPU accepted")
	}
	total, available, p := parseMemory("MemTotal: 1000 kB\nMemAvailable: 250 kB\nMemFree: 100 kB")
	if total != 1024000 || available != 256000 || p == nil || *p != 75 {
		t.Fatal("available memory incorrectly measured")
	}
	if _, _, p := parseMemory("MemTotal: 1000 kB"); p != nil {
		t.Fatal("unknown memory reported as full")
	}
	network := parseNetwork("eth0: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\nbad: broken")
	if len(network) != 1 || network["eth0"].RX != 100 || network["eth0"].TX != 200 {
		t.Fatal(network)
	}
}
func TestRatesWarmupResetAndBoundedHistory(t *testing.T) {
	now := time.Now()
	current := raw{total: 100, idle: 50, cpuOK: true, sample: Sample{Network: map[string]Traffic{"eth0": {RX: 100, TX: 200}}}}
	m := &Monitor{read: func() raw { return current }}
	m.Collect(now, Business{Requests: 10})
	if p := m.History()[0]; p.CPU != nil || p.RPS != nil || p.Network["eth0"].RXRate != nil {
		t.Fatal("warmup must be unknown")
	}
	current = raw{total: 200, idle: 75, cpuOK: true, sample: Sample{Network: map[string]Traffic{"eth0": {RX: 150, TX: 300}}}}
	m.Collect(now.Add(5*time.Second), Business{Requests: 20})
	p := m.History()[1]
	if p.CPU == nil || *p.CPU != 75 || p.RPS == nil || *p.RPS != 2 || *p.Network["eth0"].RXRate != 10 {
		t.Fatal("bad counter rate", p)
	}
	current = raw{total: 1, idle: 0, cpuOK: true, sample: Sample{Network: map[string]Traffic{"eth0": {RX: 1, TX: 1}}}}
	m.Collect(now.Add(10*time.Second), Business{Requests: 1})
	p = m.History()[2]
	if p.CPU != nil || p.RPS != nil || p.Network["eth0"].RXRate != nil {
		t.Fatal("counter reset created spike")
	}
	for i := 0; i < Capacity+10; i++ {
		current.sample.Network = map[string]Traffic{}
		m.Collect(now.Add(time.Duration(i+3)*Interval), Business{})
	}
	if len(m.History()) != Capacity {
		t.Fatal("unbounded history")
	}
}
