package app

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"stunturn/internal/certificates"
	"stunturn/internal/model"
)

const resourceFeature = "resource-store-v1"

type publishedService struct {
	Definition model.ServiceDefinition `json:"definition"`
	// Immutable adapter input, verified against Definition on every decode.
	Local   model.Service `json:"local"`
	Revoked bool          `json:"revoked,omitempty"`
}
type resourceMigration struct {
	ID             string              `json:"id"`
	Hash           string              `json:"hash"`
	LegacyID       string              `json:"legacy_id"`
	LegacyRevision string              `json:"legacy_revision"`
	Binding        model.AccessBinding `json:"binding"`
	State          string              `json:"state"`
}
type resourceReceipt struct {
	ID   string            `json:"id"`
	Hash string            `json:"hash"`
	Ref  model.ResourceRef `json:"ref"`
}
type resourceState struct {
	AddressReleases []addressRelease `json:"address_releases,omitempty"`
	// ViewFor marks an authenticated node projection; it is never authoritative state.
	ViewFor       string                    `json:"view_for,omitempty"`
	TLSAssets     []certificates.Asset      `json:"tls_assets,omitempty"`
	TLSGrants     []certificates.Grant      `json:"tls_grants,omitempty"`
	BridgeDomains []model.BridgeDomain      `json:"bridge_domains,omitempty"`
	MACs          []model.MACAllocation     `json:"macs,omitempty"`
	Schema        int                       `json:"schema"`
	Pools         []model.AddressPool       `json:"pools,omitempty"`
	Addresses     []model.AddressAllocation `json:"addresses,omitempty"`
	Network       string                    `json:"network"`
	Services      []publishedService        `json:"services"`
	Grants        []model.AccessGrant       `json:"grants"`
	Migrations    []resourceMigration       `json:"migrations,omitempty"`
	Receipts      []resourceReceipt         `json:"receipts,omitempty"`
}

func (s *resourceState) service(ref model.ResourceRef) (publishedService, bool) {
	if s != nil {
		for _, v := range s.Services {
			if v.Definition.Ref == ref {
				return v, true
			}
		}
	}
	return publishedService{}, false
}
func (s *resourceState) grant(ref model.ResourceRef) (model.AccessGrant, bool) {
	if s != nil {
		for _, v := range s.Grants {
			if v.Ref == ref {
				return v, true
			}
		}
	}
	return model.AccessGrant{}, false
}
func (s *resourceState) validate() error {
	if s == nil {
		return nil
	}
	if (s.Schema < 1 || s.Schema > resourceVersion) || !namePattern.MatchString(s.Network) || len(s.Services) > 256 || len(s.Grants) > 256 || len(s.Migrations) > 256 || len(s.Receipts) > 512 {
		return errors.New("invalid resource state version or limits")
	}
	if err := s.validatePools(); err != nil {
		return err
	}
	if err := s.validateAddresses(); err != nil {
		return err
	}
	if err := s.validateAddressReleases(); err != nil {
		return err
	}
	if err := s.validateCertificates(); err != nil {
		return err
	}
	if err := s.validateFrames(); err != nil {
		return err
	}
	seen := map[model.ResourceRef]bool{}
	for _, v := range s.Services {
		if v.Local.Protocol != "" && s.Schema < 9 {
			return errors.New("UDP port resources require schema 9")
		}
		if v.Local.HTTP != nil && s.Schema < 8 {
			return errors.New("private HTTP requires schema 8")
		}
		if len(v.Local.Families) > 0 && s.Schema < 3 {
			return errors.New("explicit service families require resource schema 3")
		}
		expected, err := publishedDefinition(s.Network, v.Definition.Owner, v.Local)
		if err != nil || validateTCPService(v.Local) != nil || v.Local.ID == "" || v.Definition.Owner == "" || !v.Local.Enabled || model.Digest(expected) != model.Digest(v.Definition) || seen[v.Definition.Ref] {
			return errors.New("invalid immutable published service")
		}
		if v.Definition.Frame != nil {
			if _, e := s.frameTargetPolicy(v.Definition, false); e != nil {
				return e
			}
		}
		if v.Definition.Network != nil {
			if _, err := s.networkTargetPolicy(v.Definition, false); err != nil {
				return err
			}
		}
		seen[v.Definition.Ref] = true
	}
	ids := map[string]bool{}
	for _, g := range s.Grants {
		service, ok := s.service(g.Service)
		if !ok || (g.Schema != 1 && g.Schema != 2 && g.Schema != 3) || g.Ref.Network != s.Network || !validResourceRef(g.Ref) || ids[g.Ref.ID] || g.Consumer == "" || g.Provider != service.Definition.Owner || !validGrantLimits(g.Limits) {
			return errors.New("invalid resource grant")
		}
		if len(g.PacketPaths) > 0 {
			if s.Schema < 12 || service.Definition.Network == nil || g.Limits.Sessions < 2 || g.Limits.ByPayload[model.Packet] < 2 {
				return errors.New("packet paths require native network schema 12")
			}
			if err := model.ValidatePacketPaths(g.PacketPaths, g.Consumer, g.Provider); err != nil {
				return err
			}
		}
		if g.Audience != "" {
			if g.Audience != "members" || s.Schema < 8 || service.Definition.Kind != "private-http" || g.Schema != 1 || g.Scope != nil || (g.Consumer != "*" && g.Consumer != s.ViewFor) {
				return errors.New("invalid membership grant")
			}
		} else if g.Consumer == "*" {
			return errors.New("wildcard requires an explicit audience")
		}
		ids[g.Ref.ID] = true
		if service.Definition.Frame != nil {
			if g.Schema != 3 || g.FrameSources == nil || g.Sources != nil || g.FrameSources.Domain != service.Definition.Frame.Targets.Domain {
				return errors.New("invalid frame grant ownership")
			}
			if _, e := s.frameSources(g.Consumer, g.FrameSources, false); e != nil {
				return e
			}
		} else if g.FrameSources != nil || g.Schema == 3 {
			return errors.New("unexpected frame source policy")
		}
		if g.Sources != nil {
			if s.Schema < 2 || g.Schema != 2 || (service.Definition.Kind != "egress" && service.Definition.Kind != "network") {
				return errors.New("source grant requires address schema 2")
			}
			structural := append([]model.AddressAllocation(nil), s.Addresses...)
			for i := range structural {
				structural[i].Enabled = true
			}
			if _, err := model.ResolveSources(s.Network, g.Consumer, g.Sources, structural); err != nil {
				return err
			}
		} else if g.Schema == 2 || service.Definition.Network != nil {
			return errors.New("source grant missing address policy")
		}
		if ((service.Definition.Kind == "egress" || service.Definition.Kind == "network" || service.Definition.Kind == "frame") && !serviceScopeWithin(service.Definition, g.Scope)) || (model.FixedStreamKind(service.Definition.Kind) && g.Scope != nil) {
			return errors.New("invalid grant traffic scope")
		}
	}
	journals := map[string]bool{}
	for _, m := range s.Migrations {
		if !dnsJobPattern.MatchString(m.ID) || journals[m.ID] || !validDigest(m.Hash) || m.LegacyID == "" || m.LegacyRevision == "" || (m.State != "prepared" && m.State != "complete" && m.State != "cancelled") {
			return errors.New("invalid migration journal")
		}
		journals[m.ID] = true
		if g, ok := s.grant(m.Binding.Grant); !ok || validBindingShape(m.Binding) != nil || m.Binding.Consumer != g.Consumer || m.Binding.Ref.Network != s.Network {
			return errors.New("migration grant missing")
		}
	}
	receipts := map[string]bool{}
	for _, r := range s.Receipts {
		_, service := s.service(r.Ref)
		_, grant := s.grant(r.Ref)
		_, address := s.address(r.Ref)
		_, pool := s.pool(r.Ref)
		_, bridge := s.bridgeDomain(r.Ref)
		_, mac := s.macAllocation(r.Ref)
		if !dnsJobPattern.MatchString(r.ID) || receipts[r.ID] || !validDigest(r.Hash) || (!service && !grant && !address && !pool && !bridge && !mac) {
			return errors.New("invalid resource receipt")
		}
		receipts[r.ID] = true
	}
	return nil
}
func validDigest(v string) bool { b, err := hex.DecodeString(v); return err == nil && len(b) == 32 }
func validResourceRef(r model.ResourceRef) bool {
	return namePattern.MatchString(r.Network) && dnsJobPattern.MatchString(r.ID) && (validDigest(r.Revision) || dnsJobPattern.MatchString(r.Revision))
}

// A typed envelope replaces the old peer_rules array only after activation.
// Old programs reject this type instead of silently discarding new authority.
type diskAlias DiskState
type resourceEnvelope struct {
	Schema    int            `json:"schema"`
	Legacy    []PeerRule     `json:"legacy"`
	Resources *resourceState `json:"resources"`
}

func (d DiskState) MarshalJSON() ([]byte, error) {
	if d.Resources != nil && d.Resources.ViewFor != "" {
		return nil, errors.New("node projection cannot be persisted as authority")
	}
	a := diskAlias(d)
	if d.Resources == nil {
		return json.Marshal(a)
	}
	if err := d.Resources.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		diskAlias
		Peers resourceEnvelope `json:"peer_rules"`
	}{a, resourceEnvelope{2, d.PeerRules, d.Resources}})
}
func (d *DiskState) UnmarshalJSON(raw []byte) error {
	var probe struct {
		Peers json.RawMessage `json:"peer_rules"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return err
	}
	if len(bytes.TrimSpace(probe.Peers)) == 0 || bytes.TrimSpace(probe.Peers)[0] != '{' {
		var a diskAlias
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		*d = DiskState(a)
		return nil
	}
	var envelope resourceEnvelope
	decoder := json.NewDecoder(bytes.NewReader(probe.Peers))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return err
	}
	if envelope.Schema != 2 || envelope.Resources == nil {
		return errors.New("unsupported authority resource envelope")
	}
	if envelope.Resources.ViewFor != "" {
		return errors.New("node projection is not authority")
	}
	if err := envelope.Resources.validate(); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	delete(fields, "peer_rules")
	rest, _ := json.Marshal(fields)
	var a diskAlias
	if err := json.Unmarshal(rest, &a); err != nil {
		return err
	}
	*d = DiskState(a)
	d.PeerRules = envelope.Legacy
	d.Resources = envelope.Resources
	return nil
}
func resourceTransition(before, after *resourceState) error {
	if after != nil && after.ViewFor != "" {
		return errors.New("cannot promote node projection")
	}
	if before != nil && (after == nil || before.Network != after.Network) {
		return errors.New("resource state cannot be downgraded or change networks")
	}
	if err := after.validate(); err != nil {
		return err
	}
	if before == nil {
		return nil
	}
	if err := certificateTransition(before, after); err != nil {
		return err
	}
	if err := frameTransition(before, after); err != nil {
		return err
	}
	if err := poolTransition(before, after); err != nil {
		return err
	}
	if err := addressTransition(before, after); err != nil {
		return err
	}
	if err := addressReleaseTransition(before, after); err != nil {
		return err
	}
	for _, old := range before.Services {
		next, ok := after.service(old.Definition.Ref)
		if !ok || old.Revoked && !next.Revoked {
			return errors.New("published service removal or unrevocation denied")
		}
		next.Revoked = old.Revoked
		if model.Digest(old) != model.Digest(next) {
			return errors.New("published service is immutable")
		}
	}
	for _, old := range before.Grants {
		next, ok := after.grant(old.Ref)
		if !ok || !old.Enabled && next.Enabled {
			return errors.New("grant removal or reactivation denied")
		}
		next.Enabled = old.Enabled
		if model.Digest(old) != model.Digest(next) {
			return errors.New("grant policy is immutable; issue a new grant")
		}
	}
	for _, old := range before.Migrations {
		found := false
		for _, next := range after.Migrations {
			if old.ID != next.ID {
				continue
			}
			found = true
			if old.State != "prepared" && old.State != next.State {
				return errors.New("terminal migration cannot change")
			}
			next.State = old.State
			if model.Digest(old) != model.Digest(next) {
				return errors.New("migration template is immutable")
			}
		}
		if !found {
			return errors.New("migration journal cannot be removed")
		}
	}
	for _, old := range before.Receipts {
		found := false
		for _, next := range after.Receipts {
			if next.ID == old.ID {
				found = next == old
			}
		}
		if !found {
			return errors.New("resource receipt cannot change or disappear")
		}
	}
	return nil
}
func validGrantLimits(l model.ResourceLimits) bool {
	if l.Sessions < 1 || l.Sessions > 128 || len(l.ByPayload) == 0 {
		return false
	}
	for k, n := range l.ByPayload {
		if (k != model.Stream && k != model.Datagram && k != model.Packet && k != model.Frame) || n < 1 || n > 128 || (k == model.Datagram && n > 64) || (k == model.Frame && n > 32) {
			return false
		}
	}
	return true
}
func scopeWithin(p *model.ExitPolicy, s *model.FlowScope) bool {
	if p == nil || s == nil || len(s.Networks) == 0 || len(s.Families) == 0 {
		return false
	}
	contains := func(a []string, v string) bool {
		for _, x := range a {
			if x == v {
				return true
			}
		}
		return false
	}
	for _, v := range s.Networks {
		if !contains(p.Networks, v) {
			return false
		}
	}
	for _, v := range s.Families {
		if !contains(p.Families, v) {
			return false
		}
	}
	return true
}
func resourceRefID(network, kind, id string) string {
	return model.Digest([]string{network, kind, id})[:48]
}
func (s *resourceState) receipt(id, hash string) (model.ResourceRef, bool, error) {
	for _, r := range s.Receipts {
		if r.ID == id {
			if r.Hash != hash {
				return model.ResourceRef{}, false, errors.New("request ID reused")
			}
			return r.Ref, true, nil
		}
	}
	return model.ResourceRef{}, false, nil
}
func (s *resourceState) remember(id, hash string, ref model.ResourceRef) error {
	if len(s.Receipts) >= 512 {
		return fmt.Errorf("resource operation receipt limit reached")
	}
	s.Receipts = append(s.Receipts, resourceReceipt{id, hash, ref})
	return nil
}
