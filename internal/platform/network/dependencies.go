package network

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
)

func validateCapturePeers(c *CaptureSpec) error {
	if len(c.Peers) > 16 || c.Scope != "" && len(c.Peers) > 0 {
		return errors.New("capture peers require bounded default-capture dependencies")
	}
	seen := map[string]bool{}
	for _, p := range c.Peers {
		if p.Reference.Owner.Network == "" || p.Reference.Owner.Node == "" || p.Reference.Owner.Binding == "" || !validToken(p.Reference.Transaction) || p.Revision == "" || p.Interface == "" || len(p.Sources) == 0 || len(p.Sources) > 16 || seen[p.Interface] {
			return errors.New("invalid or duplicate capture dependency")
		}
		seen[p.Interface] = true
		sources := map[string]bool{}
		for _, text := range p.Sources {
			a, err := netip.ParsePrefix(text)
			if err != nil || a.Bits() != a.Addr().BitLen() || a.String() != text || a.Addr().Is4In6() || sources[text] {
				return errors.New("capture dependency requires unique host sources")
			}
			sources[text] = true
		}
	}
	return nil
}

func capturePeers(r Request) []CapturePeer {
	if r.Capture == nil {
		return nil
	}
	return r.Capture.Peers
}

func (m *Transactions) validateDependencies(r Request) error {
	for _, peer := range capturePeers(r) {
		owner := peer.Reference.Owner
		if owner.Network != r.Owner.Network || owner.Node != r.Owner.Node || owner.Binding == r.Owner.Binding {
			return errors.New("capture dependency must belong to another local binding in the same network")
		}
		t := m.state.Entries[ownerKey(owner)]
		if t == nil || t.Token != peer.Reference.Transaction || t.Phase != "confirmed" || t.Error != "" || t.Request.Revision != peer.Revision || t.Request.Capture == nil || t.Request.Capture.Scope != "sources" {
			return errors.New("capture dependency must name a confirmed source-protected binding")
		}
		if len(capturePeers(t.Request)) > 0 {
			return errors.New("capture dependency cycles are not supported")
		}
		expected, supplied := slices.Clone(t.Request.Capture.Sources), slices.Clone(peer.Sources)
		slices.Sort(expected)
		slices.Sort(supplied)
		if !slices.Equal(expected, supplied) {
			return errors.New("capture dependency sources differ from owned addresses")
		}
		found := false
		for _, res := range t.Request.Resources {
			if res.Kind == TUN {
				var iface InterfaceSpec
				_ = json.Unmarshal(res.Spec, &iface)
				if iface.Name == peer.Interface {
					found = true
				}
			}
		}
		if !found {
			return errors.New("capture dependency interface is not owned by the referenced binding")
		}
	}
	return nil
}

func (m *Transactions) checkDependencies(ctx context.Context, r Request) error {
	if err := m.validateDependencies(r); err != nil {
		return err
	}
	for _, peer := range capturePeers(r) {
		t := m.state.Entries[ownerKey(peer.Reference.Owner)]
		for _, res := range t.Request.Resources {
			if err := m.driver.Verify(ctx, t.Request.Owner, t.Token, res); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Transactions) hasDependents(owner Owner, token string) bool {
	for _, t := range m.state.Entries {
		for _, p := range capturePeers(t.Request) {
			if p.Reference.Owner == owner && p.Reference.Transaction == token {
				return true
			}
		}
	}
	return false
}
