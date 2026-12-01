package app

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"time"

	"stunturn/internal/certificates"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
)

func (s *resourceState) tlsAsset(id string) (certificates.Asset, bool) {
	if s != nil {
		for _, a := range s.TLSAssets {
			if a.Ref.ID == id {
				return a, true
			}
		}
	}
	return certificates.Asset{}, false
}
func (s *resourceState) tlsGrant(id string) (certificates.Grant, bool) {
	if s != nil {
		for _, g := range s.TLSGrants {
			if g.Ref.ID == id {
				return g, true
			}
		}
	}
	return certificates.Grant{}, false
}
func (s *resourceState) validateCertificates() error {
	if s.Schema < 7 && (len(s.TLSAssets) > 0 || len(s.TLSGrants) > 0) || len(s.TLSAssets) > 128 || len(s.TLSGrants) > 256 {
		return errors.New("certificate resources require schema 7 and bounded storage")
	}
	ids := map[string]bool{}
	for _, a := range s.TLSAssets {
		if a.Validate() != nil || !validResourceRef(a.Ref) || a.Ref.Network != s.Network || ids[a.Ref.ID] {
			return errors.New("invalid certificate asset identity")
		}
		ids[a.Ref.ID] = true
	}
	for _, g := range s.TLSGrants {
		a, ok := s.tlsAsset(g.Asset.ID)
		if !ok || g.Validate(a) != nil || !validResourceRef(g.Ref) || ids[g.Ref.ID] {
			return errors.New("invalid certificate grant")
		}
		ids[g.Ref.ID] = true
	}
	return nil
}
func certificateTransition(before, after *resourceState) error {
	for _, a := range before.TLSAssets {
		n, ok := after.tlsAsset(a.Ref.ID)
		if !ok || !a.Enabled && n.Enabled {
			return errors.New("certificate asset removal or reactivation denied")
		}
		n.Enabled = a.Enabled
		if model.Digest(n) != model.Digest(a) {
			return errors.New("certificate asset is immutable")
		}
	}
	for _, g := range before.TLSGrants {
		n, ok := after.tlsGrant(g.Ref.ID)
		if !ok || !g.Enabled && n.Enabled {
			return errors.New("certificate grant removal or reactivation denied")
		}
		n.Enabled = g.Enabled
		if model.Digest(n) != model.Digest(g) {
			return errors.New("certificate grant is immutable")
		}
	}
	for _, g := range after.TLSGrants {
		if _, old := before.tlsGrant(g.Ref.ID); !old {
			a, ok := after.tlsAsset(g.Asset.ID)
			if !ok || !a.Enabled {
				return errors.New("new grant requires an active certificate asset")
			}
		}
	}
	return nil
}
func (g *Gateway) activateCertificates(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	e := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 7)
		audit(d, "tls.activate", d.Resources.Network)
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}

type certificatePublish struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Domains []string `json:"domains"`
}

func (g *Gateway) publishCertificate(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("unknown node"))
		return
	}
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	var in certificatePublish
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	key, e := base64.RawURLEncoding.DecodeString(node.PublicKey)
	if e != nil || !dnsJobPattern.MatchString(in.ID) {
		httpx.Error(w, 400, errors.New("invalid certificate identity"))
		return
	}
	slices.Sort(in.Domains)
	var result certificates.Asset
	e = g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s == nil || s.Schema < 7 || !resourceNodeKnown(*d, node.ID) {
			return errors.New("certificate resources not active or node revoked")
		}
		result = certificates.Asset{Ref: model.ResourceRef{Network: s.Network, ID: in.ID}, Owner: node.ID, OwnerKey: key, Name: in.Name, Kind: in.Kind, Domains: in.Domains, Enabled: true}
		result.Ref.Revision = model.Digest(result)
		if result.Validate() != nil {
			return errors.New("invalid certificate definition")
		}
		if old, found := s.tlsAsset(in.ID); found {
			if model.Digest(old) != model.Digest(result) {
				return errors.New("certificate asset already reserved")
			}
			result = old
			return nil
		}
		s.TLSAssets = append(s.TLSAssets, result)
		audit(d, "tls.publish", result.Ref.ID)
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, result)
}

type certificateGrantRequest struct {
	ID              string            `json:"request_id"`
	Asset           model.ResourceRef `json:"asset"`
	Consumer        string            `json:"consumer"`
	Domains         []string          `json:"domains"`
	Usages          []string          `json:"usages"`
	SharePrivateKey bool              `json:"share_private_key"`
	ExpiresAt       time.Time         `json:"expires_at"`
}

func (g *Gateway) certificateGrants(w http.ResponseWriter, r *http.Request) {
	if e := g.resourceWrites(); e != nil {
		httpx.Error(w, 409, e)
		return
	}
	if r.Method == http.MethodGet {
		s := g.store.snapshot().Resources
		httpx.Reply(w, 200, map[string]any{"schema": s.Schema, "assets": s.TLSAssets, "grants": s.TLSGrants})
		return
	}
	if r.Method == http.MethodDelete {
		e := g.store.update(func(d *DiskState) error {
			if r.PathValue("kind") == "assets" {
				for i, a := range d.Resources.TLSAssets {
					if a.Ref.ID == r.PathValue("id") {
						d.Resources.TLSAssets[i].Enabled = false
						audit(d, "tls.asset.revoke", a.Ref.ID)
						return nil
					}
				}
			}
			if r.PathValue("kind") == "grants" {
				for i, a := range d.Resources.TLSGrants {
					if a.Ref.ID == r.PathValue("id") {
						d.Resources.TLSGrants[i].Enabled = false
						audit(d, "tls.grant.revoke", a.Ref.ID)
						return nil
					}
				}
			}
			return errors.New("certificate resource missing")
		})
		if e != nil {
			httpx.Error(w, 409, e)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
		return
	}
	var in certificateGrantRequest
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || !in.ExpiresAt.After(time.Now()) || in.ExpiresAt.After(time.Now().Add(366*24*time.Hour)) {
		httpx.Error(w, 400, errors.New("request ID and expiry within one year required"))
		return
	}
	slices.Sort(in.Domains)
	slices.Sort(in.Usages)
	var result certificates.Grant
	e := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s == nil || s.Schema < 7 {
			return errors.New("activate certificate resources first")
		}
		a, ok := s.tlsAsset(in.Asset.ID)
		if !ok || a.Ref != in.Asset || !a.Enabled || !resourceNodeKnown(*d, a.Owner) {
			return errors.New("certificate asset unavailable")
		}
		var key []byte
		for _, n := range d.Nodes {
			if n.ID == in.Consumer {
				key, _ = base64.RawURLEncoding.DecodeString(n.PublicKey)
			}
		}
		result = certificates.Grant{Ref: model.ResourceRef{Network: s.Network, ID: resourceRefID(s.Network, "certificate-grant", in.ID)}, Asset: a.Ref, Consumer: in.Consumer, ConsumerKey: key, Domains: in.Domains, Usages: in.Usages, SharePrivateKey: in.SharePrivateKey, ExpiresAt: in.ExpiresAt, Enabled: true}
		result.Ref.Revision = model.Digest(result)
		if e := result.Validate(a); e != nil {
			return e
		}
		if old, found := s.tlsGrant(result.Ref.ID); found {
			if !bytes.Equal(old.ConsumerKey, key) || model.Digest(old) != model.Digest(result) {
				return errors.New("certificate grant request changed or revoked")
			}
			result = old
			return nil
		}
		s.TLSGrants = append(s.TLSGrants, result)
		audit(d, "tls.grant", result.Ref.ID)
		return nil
	})
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	httpx.Reply(w, 200, result)
}
