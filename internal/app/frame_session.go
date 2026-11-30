package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/transport/frame"
	"time"
)

func (m *ClientManager) serveFrameQUIC(ctx, setup context.Context, setupDone context.CancelFunc, p PeerRule, provider bool, carrier io.ReadWriteCloser, key *connectivity.QUICKey, remoteKey string, observe func() *connectivity.Path) error {
	current := func() error { return m.frameCurrent(p) }
	if e := current(); e != nil {
		return &peerLocalFailure{e}
	}
	release, e := m.payloadBudget(p, model.Frame)
	if e != nil {
		return &peerLocalFailure{e}
	}
	defer release()
	local, remote := p.FrameSources, p.FrameTargets
	if provider {
		local, remote = remote, local
	}
	macs := func(s *model.FrameSourcePolicy) map[frame.MAC]bool {
		out := map[frame.MAC]bool{}
		for _, v := range s.Sources {
			mac, _ := model.CanonicalMAC(v.Allocation.MAC)
			out[frame.MAC(mac)] = true
		}
		return out
	}
	localMACs, remoteMACs := macs(local), macs(remote)
	// The transport checks immutable ownership only. Stateful IP/ARP/ND policy
	// runs exactly once at the switch boundary, not again during QUIC reassembly.
	permit := func(b []byte, outgoing bool) bool {
		eth, ok := frame.Parse(b)
		if !ok {
			return false
		}
		source, target := remoteMACs, localMACs
		if outgoing {
			source, target = localMACs, remoteMACs
		}
		return source[eth.Source] && (target[eth.Destination] || eth.Destination[0]&1 != 0)
	}
	stop := context.AfterFunc(setup, func() { carrier.Close() })
	w, e := connectivity.NewFrameQUIC(ctx, carrier, key, remoteKey, provider, local.Domain.VNI, permit, current)
	stop()
	if e != nil {
		return fmt.Errorf("二层 QUIC 握手失败: %w", e)
	}
	defer w.Close()
	rtt, e := w.Probe(setup)
	if e != nil {
		return e
	}
	setupDone()
	policy := *p.ServicePolicy.Frame
	policy.Networks = p.Execution.Pipeline.Networks
	policy.Families = p.Execution.Pipeline.Families
	guard, e := frame.NewGuard(*p.FrameSources, *p.FrameTargets, policy, current)
	if e != nil {
		return &peerLocalFailure{e}
	}
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(45 * time.Second)
	var sw *frame.Switch
	for sw == nil {
		if e = current(); e != nil {
			return &peerLocalFailure{e}
		}
		m.frames.mu.Lock()
		sw = m.frames.switches[local.Domain.Ref.ID]
		m.frames.mu.Unlock()
		if sw != nil {
			break
		}
		if time.Now().After(deadline) {
			return &peerLocalFailure{errors.New("二层网络助手未就绪")}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
	peers := make([]frame.MAC, 0, len(remoteMACs))
	for mac := range remoteMACs {
		peers = append(peers, mac)
	}
	e = sw.Attach(frame.Port{ID: p.ID, Owner: remote.Owner, MACs: peers, Endpoint: w, Return: provider, Current: current, Allow: func(b []byte, outgoing bool) bool { return guard.Allow(b, outgoing != provider) }})
	if e != nil {
		return &peerLocalFailure{e}
	}
	defer sw.Detach(p.ID)
	publish := func() {
		m.peering.status(PeerStatus{Execution: p.Execution, Negotiated: true, Name: p.Name, Role: peerRole(p, m.snapshot().NodeID), Rule: p.ID, Revision: p.Revision, State: "ready", Path: observe(), RTT: float64(rtt) / float64(time.Millisecond), Active: 1})
	}
	publish()
	statuses := time.NewTicker(3 * time.Second)
	defer statuses.Stop()
	health := time.NewTicker(5 * time.Second)
	defer health.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			if e = current(); e != nil {
				return &peerLocalFailure{e}
			}
			if sw.Err() != nil {
				return &peerLocalFailure{sw.Err()}
			}
			if !sw.HasLink(p.ID) {
				return errors.New("二层链路已关闭")
			}
		case <-statuses.C:
			publish()
		case <-health.C:
			rtt, e = w.Probe(ctx)
			if e != nil {
				return e
			}
		}
	}
}
