package app

import (
	"context"
	"fmt"
	"io"
	"stunturn/internal/connectivity"
)

func (m *ClientManager) serveNativeQUIC(ctx, setup context.Context, setupDone context.CancelFunc, p PeerRule, provider bool, carrier io.ReadWriteCloser, key *connectivity.QUICKey, remoteKey string, observe func() *connectivity.Path) error {
	if err := m.nativeCurrent(p); err != nil {
		return &peerLocalFailure{err}
	}
	local, remote := p.Sources.Prefixes, p.Targets.Prefixes
	if provider {
		local, remote = remote, local
	}
	// setup bounds the handshake, while ctx owns the established session. The
	// driver's handshake also has its own finite deadline.
	stop := context.AfterFunc(setup, func() { carrier.Close() })
	w, err := connectivity.NewPacketQUIC(ctx, carrier, key, remoteKey, provider, local, remote)
	stop()
	if err != nil {
		return fmt.Errorf("原生 QUIC 握手失败: %w", err)
	}
	defer w.Close()
	return m.serveNativePacketSession(ctx, setup, setupDone, p, provider, w, observe)
}
