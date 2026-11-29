package app

import (
	"context"
	"time"
)

func (m *ClientManager) watchPeerLease(ctx context.Context, worker *peerWorker, id string) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if worker.lease.Valid(time.Now()) {
				continue
			}
			worker.cancel()
			m.peering.mu.Lock()
			if m.peering.leases[id] == &worker.lease {
				delete(m.peering.rules, id)
				delete(m.peering.leases, id)
			}
			m.peering.mu.Unlock()
			m.ingresses.ReconcileAuthorizations()
			return
		}
	}
}
