package app

import (
	"errors"
	"net/http"
	"slices"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
)

type meshGrantRequest struct {
	ID       string              `json:"request_id"`
	Services []model.ResourceRef `json:"services"`
}

// A full-mesh ACL is an explicit administrator operation. It issues ordinary
// directed grants atomically; online nodes never grant each other permission.
func (g *Gateway) meshGrants(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	var in meshGrantRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) || len(in.Services) < 2 || len(in.Services) > 16 {
		httpx.Error(w, 400, errors.New("选择 2–16 个节点网络服务"))
		return
	}
	hash := model.Digest([]any{"mesh.grants", in})
	var result []model.AccessGrant
	err := g.store.update(func(d *DiskState) error {
		s := d.Resources
		if s.Schema < 5 {
			return errors.New("请先升级原生网络资源格式")
		}
		_, done, err := s.receipt(in.ID, hash)
		if err != nil {
			return err
		}
		if done {
			for _, g := range s.Grants {
				if g.Provenance == "mesh:"+in.ID {
					result = append(result, g)
				}
			}
			return nil
		}
		services := []publishedService{}
		owners := map[string]bool{}
		domain := ""
		var families []string
		kind := ""
		for _, ref := range in.Services {
			p, ok := s.service(ref)
			if !ok || p.Revoked || (p.Definition.Network == nil && p.Definition.Frame == nil) || !resourceNodeKnown(*d, p.Definition.Owner) || owners[p.Definition.Owner] {
				return errors.New("网络服务不可用或节点重复")
			}
			currentDomain := ""
			var currentFamilies []string
			if p.Definition.Kind == "frame" {
				if _, err := model.ResolveFrameSources(s.Network, p.Definition.Owner, &p.Definition.Frame.Targets, s.BridgeDomains, s.MACs, s.Addresses); err != nil {
					return err
				}
				currentDomain = model.Digest(p.Definition.Frame.Targets.Domain)
				currentFamilies = slices.Clone(p.Definition.Frame.Families)
			} else {
				policy, err := s.networkTargetPolicy(p.Definition, true)
				if err != nil {
					return err
				}
				currentDomain = policy.RoutingDomain
				currentFamilies = p.Definition.Network.Families()
			}
			slices.Sort(currentFamilies)
			if domain == "" {
				domain = currentDomain
				families = currentFamilies
				kind = p.Definition.Kind
			} else if domain != currentDomain || kind != p.Definition.Kind || !slices.Equal(families, currentFamilies) {
				return errors.New("全互联节点需属于相同网络类型、隔离域和地址族")
			}

			owners[p.Definition.Owner] = true
			services = append(services, p)
		}
		for _, provider := range services {
			for _, consumer := range services {
				if provider.Definition.Owner == consumer.Definition.Owner {
					continue
				}
				request := grantRequest{ID: resourceRefID(s.Network, "mesh-edge", in.ID+provider.Definition.Owner+":"+consumer.Definition.Owner), Service: provider.Definition.Ref, Consumer: consumer.Definition.Owner}
				if kind == "frame" {
					sources := consumer.Definition.Frame.Targets
					request.FrameSources = &sources
				} else {
					sources := consumer.Definition.Network.Targets
					request.Sources = &sources
				}
				grant, err := createResourceGrant(s, request)
				if err != nil {
					return err
				}
				grant.Provenance = "mesh:" + in.ID
				result = append(result, grant)
			}
		}
		if len(s.Grants)+len(result) > 256 {
			return errors.New("授权容量不足；请减少节点或使用已有授权")
		}
		s.Grants = append(s.Grants, result...)
		audit(d, "mesh.authorize", in.ID)
		return s.remember(in.ID, hash, result[0].Ref)
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, result)
}
