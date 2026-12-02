package app

import (
	"context"
	"errors"
	"stunturn/internal/model"
	"stunturn/internal/storage"
	"time"
)

func (m *ClientManager) meshPublication(ctx context.Context, c meshConfig) error {
	otherDomains := m.otherMeshDomains(c)
	s := m.meshService(c)
	node := m.snapshot().NodeID
	m.peering.mu.Lock()
	next := append([]model.Service(nil), m.peering.services...)
	found := false
	changed := false
	for i, old := range next {
		if old.Network == nil || otherDomains[old.Network.Targets.RoutingDomain] || old.ID != resourceRefID(c.Network, "mesh-local", node+"\x00"+old.Network.Targets.RoutingDomain) {
			continue
		}
		if c.Enabled && old.ID == s.ID {
			found = true
			if model.Digest(old) != model.Digest(s) {
				next[i] = s
				changed = true
			}
		} else if old.Enabled {
			next[i].Enabled = false
			changed = true
		}
	}
	if c.Enabled && !found {
		next = append(next, s)
		changed = true
	}
	if changed {
		if err := storage.WriteJSON(m.peering.file, next); err != nil {
			m.peering.mu.Unlock()
			return err
		}
		m.peering.services = next
	}
	m.peering.mu.Unlock()
	if !c.Enabled {
		return nil
	}
	m.bindings.mu.Lock()
	if m.bindings.view == nil || !m.bindings.lease.Valid(time.Now()) {
		m.bindings.mu.Unlock()
		return errors.New("等待 Mesh 权威状态")
	}
	def, err := publishedDefinition(c.Network, node, s)
	if err != nil {
		m.bindings.mu.Unlock()
		return err
	}
	existing, ok := m.bindings.view.service(def.Ref)
	m.bindings.mu.Unlock()
	if ok {
		if existing.Revoked {
			return errors.New("Mesh 服务版本已被撤销，请更新配置后重新授权")
		}
		return nil
	}
	_, err = m.resourceRequest(ctx, "POST", "/node-api/resources/services", publishRequest{ID: resourceRefID(c.Network, "mesh-publish", model.Digest(def)), Service: s})
	return err
}
