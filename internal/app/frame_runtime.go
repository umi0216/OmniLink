package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/platform/tap"
	"stunturn/internal/transport/frame"
	"time"
)

// Only Network Manager creates interfaces, addresses, routes and lease gates.
// The ordinary node account opens the resulting TAP and owns the Frame switch.
func (m *ClientManager) maintainFrames(ctx context.Context) {
	if m.frames == nil || m.config.NetworkSocket == "" {
		return
	}
	n := m.frames
	// Publishing a new declaration may need a controller. Existing domains
	// renew solely from their own valid authority cache, independently of that
	// request's latency or failure. Do not couple every TAP to a global error.
	declarations, stopDeclarations := context.WithCancel(ctx)
	declarationsDone := make(chan struct{})
	go func() {
		defer close(declarationsDone)
		m.maintainFrameDeclarations(declarations)
	}()
	defer func() { stopDeclarations(); <-declarationsDone }()
	active := map[string]network.Status{}
	closeSwitch := func(id string) {
		n.mu.Lock()
		sw := n.switches[id]
		delete(n.switches, id)
		n.mu.Unlock()
		if sw != nil {
			sw.Close()
		}
	}
	recoverOne := func(id string) error {
		closeSwitch(id)
		s := active[id]
		if s.Transaction == "" {
			return nil
		}
		ref := network.TransactionRef{Owner: s.Owner, Transaction: s.Transaction}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = m.meshHelper(cleanup, "lease", network.GuardLease{TransactionRef: ref}, nil)
		if e := m.meshHelper(cleanup, "recover", ref, nil); e != nil {
			return e
		}
		delete(active, id)
		return nil
	}
	defer func() {
		for id := range active {
			_ = recoverOne(id)
		}
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		configs := n.snapshot()
		var state struct {
			Transactions []network.Status `json:"transactions"`
		}
		helperErr := m.meshHelper(ctx, "status", nil, &state)
		if helperErr == nil {
			for _, s := range state.Transactions {
				if strings.HasPrefix(s.Owner.Binding, "frame-") && s.Owner.Node == m.snapshot().NodeID {
					id := strings.TrimPrefix(s.Owner.Binding, "frame-")
					if _, ok := active[id]; !ok {
						active[id] = s
					}
				}
			}
		}
		wanted := map[string]bool{}
		for _, c := range configs {
			if c.Enabled && m.roles.Has("bridge") {
				wanted[c.Ownership.Domain.ID] = true
			}
		}
		for id := range active {
			if !wanted[id] {
				err := recoverOne(id)
				n.mu.Lock()
				n.states[id] = frameLocalState{State: "stopped", Error: errorText(err)}
				n.mu.Unlock()
			}
		}
		for _, c := range configs {
			if !wanted[c.Ownership.Domain.ID] {
				continue
			}
			id := c.Ownership.Domain.ID
			request, until, err := m.frameRequest(c)
			if helperErr != nil {
				err = helperErr
			}
			s := active[id]
			n.mu.Lock()
			sw := n.switches[id]
			n.mu.Unlock()
			if sw != nil && sw.Err() != nil {
				err = errors.New("TAP 已停止")
			}
			if err == nil && s.Transaction != "" && (s.AppliedRevision != request.Revision || s.Error != "") {
				err = recoverOne(id)
				s = active[id]
				sw = nil
			}
			if err == nil && s.Transaction == "" {
				var plan network.Plan
				err = m.meshHelper(ctx, "plan", request, &plan)
				if err == nil {
					err = m.meshHelper(ctx, "apply", plan, &s)
					if s.Transaction != "" {
						active[id] = s
					}
				}
			}
			if err == nil {
				ref := network.TransactionRef{Owner: s.Owner, Transaction: s.Transaction}
				err = m.meshHelper(ctx, "lease", network.GuardLease{TransactionRef: ref, Until: until}, nil)
				if err == nil && sw == nil {
					var dev frame.Endpoint
					dev, err = tap.Open(c.Interface)
					if err == nil {
						m.bindings.mu.Lock()
						own, check := validateFrameConfig(c, m.bindings.view, m.snapshot().NodeID, time.Now())
						m.bindings.mu.Unlock()
						if check != nil {
							dev.Close()
							err = check
						} else {
							mac, _ := model.CanonicalMAC(own.Sources[0].Allocation.MAC)
							sw, err = frame.NewSwitch(ctx, dev, []frame.MAC{frame.MAC(mac)})
							if err != nil {
								dev.Close()
							} else {
								n.mu.Lock()
								n.switches[id] = sw
								n.mu.Unlock()
							}
						}
					}
				}
				if err == nil && s.Phase == "pending" {
					err = m.meshHelper(ctx, "confirm", ref, &s)
					active[id] = s
				}
			}
			if err != nil {
				if cleanup := recoverOne(id); cleanup != nil {
					err = fmt.Errorf("%v; 清理: %w", err, cleanup)
				}
			}
			view := frameLocalState{State: "ready", Revision: request.Revision}
			if err != nil {
				view.State = "waiting"
				view.Error = err.Error()
			}
			n.mu.Lock()
			n.states[id] = view
			n.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (m *ClientManager) maintainFrameDeclarations(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		configs := m.frames.snapshot()
		// Bindings use cached authority and must reconcile even when another
		// domain cannot publish. They still reject revoked or expired grants.
		bindingErr := m.frameBindings(configs)
		publishErr := m.framePublications(ctx, configs)
		m.frames.mu.Lock()
		m.frames.declarationError = errorText(errors.Join(bindingErr, publishErr))
		m.frames.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
