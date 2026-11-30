package app

import (
	"stunturn/internal/model"
	"time"
)

// Diagnostics are observations, never authorization or a probe of a user's target.
// A healthy tunnel does not imply that the target or host TUN/routes are healthy.
type bindingDiagnostic struct {
	Code    string     `json:"code"`
	Phase   string     `json:"phase"`
	Detail  string     `json:"detail,omitempty"`
	Updated *time.Time `json:"updated,omitempty"`
}

func diagnoseBinding(b model.AccessBinding, consumer string, view *resourceState, valid bool, rule PeerRule, status PeerStatus, now time.Time) bindingDiagnostic {
	d := bindingDiagnostic{Phase: "authorization"}
	switch {
	case !b.Enabled:
		d.Code, d.Phase = "stopped", "local"
	case b.Consumer != consumer:
		d.Code = "identity_changed"
	case view == nil:
		d.Code = "authorization_missing"
	case !valid:
		d.Code = "authorization_expired"
	default:
		grant, ok := view.grant(b.Grant)
		if !ok {
			d.Code = "grant_missing"
			return d
		}
		if !grant.Enabled {
			d.Code = "grant_revoked"
			return d
		}
		service, ok := view.service(grant.Service)
		if !ok || service.Revoked {
			d.Code = "service_unavailable"
			return d
		}
		if _, err := resourceRule(view, b); err != nil {
			d.Code = "access_rejected"
			d.Detail = err.Error()
			return d
		}
		d.Phase = "assignment"
		if rule.Binding == nil || *rule.Binding != b.Ref || rule.ResourceGrant == nil || rule.ResourceGrant.Ref != b.Grant || rule.Consumer != consumer {
			d.Code = "awaiting_assignment"
			return d
		}
		d.Phase = "connection"
		if status.Rule != rule.ID || status.Revision != rule.Revision || status.State == "" {
			d.Code = "awaiting_status"
			return d
		}
		if !status.Updated.IsZero() {
			updated := status.Updated
			d.Updated = &updated
		}
		d.Detail = status.Error
		switch status.State {
		case "ready":
			if status.Updated.IsZero() || now.Sub(status.Updated) > 15*time.Second || status.Updated.After(now.Add(5*time.Second)) {
				d.Code = "status_stale"
			} else {
				d.Code = "ready"
				d.Phase = "ready"
			}
		case "retrying":
			d.Code = "retrying"
		case "connecting":
			d.Code = "connecting"
		default:
			d.Code = "awaiting_status"
		}
	}
	return d
}

func (m *ClientManager) bindingRead(consumer string, now time.Time) map[string]any {
	// Never hold the peer and binding locks together. Match exact immutable refs so
	// observations from a replaced binding cannot make the new revision look ready.
	rules := map[model.ResourceRef]PeerRule{}
	observed := map[string]PeerStatus{}
	m.peering.mu.Lock()
	for id, rule := range m.peering.rules {
		if rule.Binding != nil && rule.Consumer == consumer {
			rules[*rule.Binding] = rule
			observed[id] = m.peering.statuses[id]
		}
	}
	m.peering.mu.Unlock()
	s := m.bindings
	s.mu.Lock()
	defer s.mu.Unlock()
	managed := []string{}
	managedFrames := []string{}
	statuses := map[string]PeerStatus{}
	diagnostics := map[string]bindingDiagnostic{}
	valid := s.view != nil && s.lease.Valid(now)
	for _, b := range s.disk.Bindings {
		if managedNetworkBinding(b, consumer) == "mesh" {
			managed = append(managed, b.Ref.ID)
		}
		if managedNetworkBinding(b, consumer) == "frame" {
			managedFrames = append(managedFrames, b.Ref.ID)
		}
		rule := rules[b.Ref]
		status := observed[rule.ID]
		diagnostics[b.Ref.ID] = diagnoseBinding(b, consumer, s.view, valid, rule, status, now)
		if b.Enabled && b.Consumer == consumer && rule.ResourceGrant != nil && rule.ResourceGrant.Ref == b.Grant && status.Rule == rule.ID && status.Revision == rule.Revision && status.State != "" {
			statuses[b.Ref.ID] = status
		}
	}
	return map[string]any{"managed_by_frame": managedFrames, "managed_by_mesh": managed, "bindings": append([]model.AccessBinding{}, s.disk.Bindings...), "resources": s.view, "valid_until": s.until, "authorization_valid": valid, "statuses": statuses, "diagnostics": diagnostics}
}
