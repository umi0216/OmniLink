package app

import (
	"context"
	"errors"
	"fmt"
	"stunturn/internal/connectivity"
	"stunturn/internal/mesh"
	"stunturn/internal/transport/packet"
	"sync"
	"time"
)

type nativePacketSession interface {
	packet.Endpoint
	Probe(context.Context) (time.Duration, error)
}

// Protocol drivers retain their own packet framing and encryption. Only the
// authorized attachment, resource lifetime and path health are shared.
func (m *ClientManager) serveNativePacketSession(ctx, setup context.Context, setupDone context.CancelFunc, p PeerRule, provider bool, w nativePacketSession, observe func() *connectivity.Path) error {
	run, stop := context.WithCancel(ctx)
	defer stop()
	closeOnStop := context.AfterFunc(run, func() { w.Close() })
	defer closeOnStop()
	rtt, err := w.Probe(setup)
	recordRouteProbe(ctx, rtt, err)
	if err != nil {
		tracePeer(ctx, "initial_probe_failed", err)
		return fmt.Errorf("原生包路径无法承载 MTU 1280: %w", err)
	}
	tracePeer(ctx, "initial_probe_ok", nil, "rtt_ms", rtt.Milliseconds())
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
	lastPhase := ""
	publish := func() {
		phase := "connecting"
		active := int64(0)
		attached := m.meshAttached(p)
		if attached {
			phase = "ready"
			active = 1
		}
		if phase != lastPhase {
			tracePeer(ctx, "packet_attachment", nil, "state", phase)
			lastPhase = phase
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
			var endpoint *mesh.EndpointError
			if errors.As(err, &endpoint) {
				return err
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
			recordRouteProbe(ctx, answer.rtt, answer.err)
			probing = false
			if answer.err != nil {
				tracePeer(ctx, "health_probe_failed", answer.err)
				return fmt.Errorf("原生包路径健康检查失败: %w", answer.err)
			}
			rtt = answer.rtt
		}
	}
}
