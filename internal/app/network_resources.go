package app

import (
	"errors"
	"net/http"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"time"
)

func serviceFlowPolicy(s model.ServiceDefinition) *model.ExitPolicy {
	if s.Frame != nil {
		return &model.ExitPolicy{Networks: s.Frame.Networks, Families: s.Frame.Families}
	}
	if s.Network != nil {
		return &model.ExitPolicy{Networks: s.Network.Networks, Families: s.Network.Families()}
	}
	return s.Exit
}
func serviceScopeWithin(s model.ServiceDefinition, scope *model.FlowScope) bool {
	return scopeWithin(serviceFlowPolicy(s), scope) && ((s.Network == nil && s.Frame == nil) || !scope.DomainTarget)
}
func (s *resourceState) networkTargetPolicy(def model.ServiceDefinition, live bool) (model.SourcePolicy, error) {
	if s.Schema < 5 || def.Network == nil {
		return model.SourcePolicy{}, errors.New("native network requires resource schema 5")
	}
	allocations := s.Addresses
	if !live {
		allocations = append([]model.AddressAllocation(nil), allocations...)
		for i := range allocations {
			allocations[i].Enabled = true
		}
	}
	policy, err := model.ResolveSources(s.Network, def.Owner, &def.Network.Targets, allocations)
	if err != nil {
		return policy, err
	}
	if live && !policy.ExpiresAt.After(time.Now()) {
		return policy, errors.New("network target ownership expired")
	}
	return policy, nil
}
func (g *Gateway) activateNativeNetwork(w http.ResponseWriter, r *http.Request) {
	if err := g.resourceWrites(); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		d.Resources.Schema = max(d.Resources.Schema, 5)
		audit(d, "native-network.activate", d.Resources.Network)
		return nil
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, g.store.snapshot().Resources)
}
