package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/routing"
)

// Caller holds the local binding lock. Domain selectors refer to another local
// traffic binding; they neither introduce a grant nor modify the provider.
func validateDomainBindings(s *bindingStore, b model.AccessBinding) error {
	if b.Access.DNS == nil || len(b.Access.DNS.Routes) == 0 {
		return nil
	}
	if err := model.ValidateDomainSelectors(b.Ref.Network, b.Access.DNS.Routes); err != nil {
		return err
	}
	for _, selector := range b.Access.DNS.Routes {
		found := false
		for _, target := range s.disk.Bindings {
			if target.Ref != selector.Binding || target.Consumer != b.Consumer || !target.Enabled || target.Access.Mode != "packet-listener" {
				continue
			}
			p, err := resourceRule(s.view, target)
			if err == nil && p.Sources != nil {
				found = true
				break
			}
		}
		if !found {
			return errors.New("域名出口需要本节点有效的包接入修订")
		}
	}
	return nil
}

func (m *ClientManager) domainObserver(rule PeerRule) func(context.Context, dnsmessage.Question, *dnsmessage.Message) error {
	return func(ctx context.Context, q dnsmessage.Question, reply *dnsmessage.Message) error {
		if rule.Binding == nil || rule.Access == nil || rule.Access.DNS == nil || m.domainCache == nil || m.domainCacheError != nil {
			return errors.New("域名路由缓存不可用，已阻止回退")
		}
		if err := m.checkConsumerGrant(rule); err != nil {
			return err
		}
		return m.domainCache.Observe(ctx, *rule.Binding, rule.Access.DNS.Routes, q, reply, func(ctx context.Context, target model.ResourceRef, addresses []routing.ResolvedAddress) error {
			return m.admitDomainAddresses(ctx, rule, target, addresses)
		})
	}
}

func (m *ClientManager) currentDomainBinding(parent PeerRule, target model.ResourceRef) (model.AccessBinding, error) {
	if parent.Binding == nil || parent.Binding.Network != target.Network {
		return model.AccessBinding{}, errors.New("域名路由所属网络不符")
	}
	if err := m.checkConsumerGrant(parent); err != nil {
		return model.AccessBinding{}, err
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	if m.bindings.view == nil || !m.bindings.lease.Valid(time.Now()) {
		return model.AccessBinding{}, errors.New("域名路由授权已过期")
	}
	for _, b := range m.bindings.disk.Bindings {
		if b.Ref != target || b.Consumer != parent.Consumer || !b.Enabled || b.Access.Mode != "packet-listener" {
			continue
		}
		if rule, err := resourceRule(m.bindings.view, b); err != nil || rule.Sources == nil {
			return model.AccessBinding{}, errors.New("域名出口授权已失效")
		}
		return b, nil
	}
	return model.AccessBinding{}, errors.New("域名出口已停止或修订变化")
}

func (m *ClientManager) admitDomainAddresses(ctx context.Context, parent PeerRule, target model.ResourceRef, addresses []routing.ResolvedAddress) error {
	if m.config.NetworkSocket == "" {
		return errors.New("域名分流需要网络助手")
	}
	b, err := m.currentDomainBinding(parent, target)
	if err != nil {
		return err
	}
	code, raw, err := network.Forward(ctx, m.config.NetworkSocket, "GET", "status", nil)
	if err != nil || code != 200 {
		return errors.New("网络助手不可达，域名请求已阻断")
	}
	var view struct {
		Transactions []network.Status `json:"transactions"`
	}
	if json.Unmarshal(raw, &view) != nil {
		return errors.New("无效的网络助手状态")
	}
	var state network.Status
	for _, s := range view.Transactions {
		if s.Owner.Network == b.Ref.Network && s.Owner.Node == b.Consumer && s.Owner.Binding == b.Ref.ID && s.AppliedRevision == b.Ref.Revision && s.Phase == "confirmed" && s.Error == "" && s.Selection != nil {
			state = s
			break
		}
	}
	if state.Transaction == "" {
		return errors.New("请先应用并确认出口的域名路由接口")
	}
	if err = m.renewNetworkGuard(ctx, state); err != nil {
		return err
	}
	if _, err = m.currentDomainBinding(parent, target); err != nil {
		return err
	}
	if len(addresses) > 0 {
		req := network.SelectRequest{TransactionRef: network.TransactionRef{Owner: state.Owner, Transaction: state.Transaction}}
		for _, a := range addresses {
			req.Addresses = append(req.Addresses, network.AddressSelection{Address: a.Address.String(), Until: a.Until})
		}
		body, _ := json.Marshal(req)
		code, raw, err = network.Forward(ctx, m.config.NetworkSocket, "POST", "select", bytes.NewReader(body))
		if err != nil {
			return err
		}
		if code != 200 {
			var failure struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(raw, &failure)
			if failure.Error != "" {
				return errors.New(failure.Error)
			}
			return errors.New("域名地址未获路由许可")
		}
		var installed []network.AddressSelection
		if json.Unmarshal(raw, &installed) != nil || len(installed) != len(addresses) {
			return errors.New("域名路由回执不完整")
		}
		for _, wanted := range addresses {
			found := false
			for _, got := range installed {
				if got.Address == wanted.Address.String() && !got.Until.Before(wanted.Until) {
					found = true
					break
				}
			}
			if !found {
				return errors.New("域名路由回执与请求不符")
			}
		}
	}
	_, err = m.currentDomainBinding(parent, target)
	return err
}
