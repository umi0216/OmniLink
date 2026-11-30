package app

import (
	"context"
	"fmt"
	"io"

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
	return m.serveNativePacketSession(run, setup, setupDone, p, provider, w, observe)
}
