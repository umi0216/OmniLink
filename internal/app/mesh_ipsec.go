package app

import (
	"context"
	"errors"
	"io"
	"stunturn/internal/connectivity"
	"stunturn/internal/platform/ipsec"
	"time"
)

func (m *ClientManager) ipsecLease(p PeerRule) (time.Time, error) {
	if e := m.nativeCurrent(p); e != nil {
		return time.Time{}, e
	}
	now := time.Now()
	m.bindings.mu.Lock()
	remaining := m.bindings.lease.Remaining(now)
	m.bindings.mu.Unlock()
	m.peering.mu.Lock()
	lease := m.peering.leases[p.ID]
	m.peering.mu.Unlock()
	if lease == nil {
		return time.Time{}, errors.New("IPsec requires current session assignment")
	}
	remaining = min(remaining, lease.Remaining(now), ipsec.MaxLease)
	until := now.Add(remaining)
	for _, expiry := range []time.Time{p.Sources.ExpiresAt, p.Targets.ExpiresAt} {
		if expiry.Before(until) {
			until = expiry
		}
	}
	if !until.After(now) {
		return time.Time{}, errors.New("IPsec authority expired")
	}
	return until, nil
}
func (m *ClientManager) serveNativeIPsec(ctx, setup context.Context, setupDone context.CancelFunc, p PeerRule, provider bool, carrier io.ReadWriteCloser, key *connectivity.Key, remoteKey, execution string, observe func() *connectivity.Path) (result error) {
	defer func() {
		var local *ipsec.LocalError
		if errors.As(result, &local) {
			result = &peerLocalFailure{result}
		}
	}()
	if _, e := m.ipsecLease(p); e != nil {
		return &peerLocalFailure{e}
	}
	secret, e := connectivity.IPsecSecret(key, remoteKey, execution)
	if e != nil {
		return &peerLocalFailure{e}
	}
	local, remote := p.Sources.Prefixes, p.Targets.Prefixes
	if provider {
		local, remote = remote, local
	}
	spec := ipsec.Spec{LocalID: key.Public(), RemoteID: remoteKey, Secret: secret, Initiator: !provider, LocalPrefixes: local, RemotePrefixes: remote}
	managed, e := ipsec.Dial(ctx, setup, m.config.NetworkSocket, spec, carrier, func() (time.Time, error) { return m.ipsecLease(p) })
	if e != nil {
		return e
	}
	defer managed.Close()
	w, e := connectivity.NewPacketIPsec(ctx, managed, local, remote)
	if e != nil {
		return e
	}
	defer w.Close()
	return m.serveNativePacketSession(ctx, setup, setupDone, p, provider, w, observe)
}
