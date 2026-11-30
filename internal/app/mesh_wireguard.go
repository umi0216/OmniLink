package app

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"stunturn/internal/connectivity"
)

// Local authorization/interface failures must not poison ICE path health or
// trigger a transport fallback. The worker still reports and retries the error.
type peerLocalFailure struct{ error }

func (e *peerLocalFailure) Unwrap() error { return e.error }

func (m *ClientManager) serveNativeWireGuard(ctx, setup context.Context, setupDone context.CancelFunc, p PeerRule, provider bool, carrier io.ReadWriteCloser, key *connectivity.Key, remoteKey string, observe func() *connectivity.Path) error {
	if err := m.nativeCurrent(p); err != nil {
		return &peerLocalFailure{err}
	}
	local, remote := p.Sources.Prefixes, p.Targets.Prefixes
	if provider {
		local, remote = remote, local
	}
	w, err := connectivity.NewPacketWireGuard(carrier, key, remoteKey, local, remote)
	if err != nil {
		return &peerLocalFailure{err}
	}
	defer w.Close()
	run, stop := context.WithCancel(ctx)
	defer stop()
	closeOnStop := context.AfterFunc(run, func() { w.Close() })
	defer closeOnStop()
	if err = w.WaitHandshake(setup); err != nil {
		return fmt.Errorf("原生 WireGuard 握手失败: %w", err)
	}
	rtt, err := w.Probe(setup)
	if err != nil {
		return fmt.Errorf("原生包路径无法承载 MTU 1280: %w", err)
	}
	setupDone()
	finished := make(chan error, 1)
	go func() { finished <- m.serveNativeEndpoint(run, w, p, provider) }()
	// Always join the attachment before returning; it owns its native budget.
	joined := false
	defer func() {
		stop()
		w.Close()
		if !joined {
			<-finished
		}
	}()
	publish := func() {
		phase := "connecting"
		active := int64(0)
		m.native.mu.Lock()
		attached := m.native.router != nil && m.native.router.HasLink(p.ID)
		m.native.mu.Unlock()
		if attached {
			phase = "ready"
			active = 1
		}
		m.peering.status(PeerStatus{Execution: p.Execution, Negotiated: true, Name: p.Name, Role: peerRole(p, m.snapshot().NodeID), Rule: p.ID, Revision: p.Revision, State: phase, Path: observe(), RTT: float64(rtt) / float64(time.Millisecond), Active: active})
	}
	type probeResult struct {
		rtt time.Duration
		err error
	}
	replies := make(chan probeResult, 1)
	var probes sync.WaitGroup
	defer func() { stop(); w.Close(); probes.Wait() }()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	statuses := time.NewTicker(3 * time.Second)
	defer statuses.Stop()
	health := time.NewTicker(5 * time.Second)
	defer health.Stop()
	probing := false
	publish()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-finished:
			joined = true
			if err == nil {
				return nil
			}
			return &peerLocalFailure{err}
		case <-tick.C:
			if err := m.nativeCurrent(p); err != nil {
				return &peerLocalFailure{err}
			}
		case <-statuses.C:
			publish()
		case <-health.C:
			if !probing {
				probing = true
				probes.Add(1)
				go func() {
					defer probes.Done()
					r, e := w.Probe(run)
					select {
					case replies <- probeResult{r, e}:
					case <-run.Done():
					}
				}()
			}
		case answer := <-replies:
			probing = false
			if answer.err != nil {
				return fmt.Errorf("原生包路径健康检查失败: %w", answer.err)
			}
			rtt = answer.rtt
		}
	}
}
