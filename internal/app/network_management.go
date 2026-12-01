package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"stunturn/internal/model"
	"stunturn/internal/transport/packet"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/platform/network"
)

func (m *ClientManager) networkAPI(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("operation")
	if action == "" {
		action = "status"
	}
	if r.Method == "POST" && (action == "host-import" || action == "host-export") {
		var input struct {
			Interface string             `json:"interface"`
			Text      string             `json:"text"`
			Rules     []network.HostRule `json:"rules"`
		}
		if err := httpx.Decode(w, r, &input); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if action == "host-import" {
			rules, err := network.ImportIPTables(input.Text, input.Interface)
			if err != nil {
				httpx.Error(w, 400, err)
				return
			}
			httpx.Reply(w, 200, map[string]any{"rules": rules})
		} else {
			text, err := network.ExportIPTables(input.Interface, input.Rules)
			if err != nil {
				httpx.Error(w, 400, err)
				return
			}
			httpx.Reply(w, 200, map[string]string{"text": text})
		}
		return
	}
	if action == "lease" || action == "select" {
		httpx.Error(w, 403, errors.New("内核许可仅由授权执行器续期"))
		return
	}
	if m.config.NetworkSocket == "" {
		if r.Method == "GET" && action == "status" {
			httpx.Reply(w, 200, map[string]any{"available": false, "reason": "未启用网络助手", "transactions": []any{}})
			return
		}
		httpx.Error(w, 409, errors.New("未启用网络助手"))
		return
	}
	if r.Method == "POST" && (action == "plan" || action == "apply") {
		var request network.Request
		var value any
		if action == "plan" {
			if err := httpx.Decode(w, r, &request); err != nil {
				httpx.Error(w, 400, err)
				return
			}
			prepared, _, err := m.prepareKernelGuard(request, true)
			if err != nil {
				httpx.Error(w, 409, err)
				return
			}
			request = prepared
			value = request
		} else {
			var plan network.Plan
			if err := httpx.Decode(w, r, &plan); err != nil {
				httpx.Error(w, 400, err)
				return
			}
			request = plan.Request
			if _, _, err := m.prepareKernelGuard(request, false); err != nil {
				httpx.Error(w, 409, err)
				return
			}
			value = plan
		}
		if err := m.validateNetworkBinding(request); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		data, _ := json.Marshal(value)
		r.Body = io.NopCloser(bytes.NewReader(data))
	}
	if r.Method == "POST" && (action == "recover" || action == "confirm") {
		var ref network.TransactionRef
		if err := httpx.Decode(w, r, &ref); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if strings.HasPrefix(ref.Owner.Binding, "mesh-") && m.native.config().Enabled {
			httpx.Error(w, 409, errors.New("请在 Mesh 配置中停用自动管理"))
			return
		}
		if strings.HasPrefix(ref.Owner.Binding, "frame-") && m.frames != nil {
			for _, c := range m.frames.snapshot() {
				if c.Enabled && frameOwner(c, m.snapshot().NodeID) == ref.Owner {
					httpx.Error(w, 409, errors.New("请先停用二层自动管理"))
					return
				}
			}
		}
		data, _ := json.Marshal(ref)
		r.Body = io.NopCloser(bytes.NewReader(data))
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	code, data, err := network.Forward(r.Context(), m.config.NetworkSocket, r.Method, action, r.Body)
	if err != nil {
		httpx.Error(w, 503, errors.New("网络助手不可达；已有配置不会因此回退本机出口"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(data)
}
func (g *Gateway) networkAPI(w http.ResponseWriter, r *http.Request) {
	if g.local == nil {
		httpx.Reply(w, 409, map[string]string{"error": "请先启用统一节点"})
		return
	}
	g.local.networkAPI(w, r)
}

func (m *ClientManager) validateNetworkBinding(r network.Request) error {
	for _, resource := range r.Resources {
		if resource.Kind == network.HostNetwork {
			return network.ValidateHostRequest(r)
		}
	}
	if r.Owner.Network == "local-system" && r.Owner.Node == "local" {
		if r.KernelGuard {
			return errors.New("内核守卫需要已授权的包接入")
		}
		for _, v := range r.Resources {
			if v.Kind != network.TUN && v.Kind != network.TAP {
				return errors.New("路由配置需要本机包接入")
			}
		}
		return nil
	}
	node := m.snapshot().NodeID
	if node == "" || r.Owner.Node != node {
		return errors.New("配置必须属于当前节点")
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	if m.bindings.view == nil || !m.bindings.lease.Valid(time.Now()) {
		return errors.New("接入授权不可用")
	}
	if r.Capture != nil {
		for _, peer := range r.Capture.Peers {
			found := false
			for _, b := range m.bindings.disk.Bindings {
				if b.Ref.Network != r.Owner.Network || b.Ref.Network != peer.Reference.Owner.Network || b.Ref.ID != peer.Reference.Owner.Binding || b.Ref.Revision != peer.Revision || b.Consumer != node || peer.Reference.Owner.Node != node || !b.Enabled || b.Access.Mode != "packet-listener" {
					continue
				}
				rule, err := resourceRule(m.bindings.view, b)
				if err != nil || rule.Sources == nil {
					continue
				}
				allowed, err := model.ParseSourceSet(rule.Sources.Prefixes)
				if err != nil {
					continue
				}
				selected, err := model.ParseSourceSet(peer.Sources)
				if err == nil && allowed.Contains(selected) {
					found = true
					break
				}
			}
			if !found {
				return errors.New("其他出口的接入修订或源地址授权已失效")
			}
		}
	}
	for _, b := range m.bindings.disk.Bindings {
		if b.Ref.Network != r.Owner.Network || b.Ref.ID != r.Owner.Binding || b.Ref.Revision != r.Revision || b.Consumer != node {
			continue
		}
		rule, err := resourceRule(m.bindings.view, b)
		if err != nil {
			return err
		}
		if b.Access.Mode == "dns" {
			return validateDNSBindingRequest(r, b)
		}
		if b.Access.Mode != "packet-listener" || rule.Sources == nil {
			return errors.New("需要具有源地址授权的包接入")
		}
		allowed, err := model.ParseSourceSet(rule.Sources.Prefixes)
		if err != nil {
			return err
		}
		count := 0
		for _, v := range r.Resources {
			if v.Kind == network.Rule {
				var selector network.RuleSpec
				if json.Unmarshal(v.Spec, &selector) != nil {
					return errors.New("路由选择条件无效")
				}
				if selector.Source != "" {
					selected, err := model.ParseSourceSet([]string{selector.Source})
					if err != nil || !allowed.Contains(selected) {
						return errors.New("路由源地址超出接入授权")
					}
				}
			}
			if v.Kind == network.TAP {
				return errors.New("当前执行器不支持二层帧")
			}
			if v.Kind == network.Route {
				var spec network.RouteSpec
				if json.Unmarshal(v.Spec, &spec) != nil {
					return errors.New("路由配置无效")
				}
				for _, route := range spec.Routes {
					prefix, err := netip.ParsePrefix(route.Destination)
					family := "ipv4"
					if prefix.Addr().Is6() {
						family = "ipv6"
					}
					if err != nil || !slices.Contains(b.Access.Families, family) {
						return errors.New("路由地址族超出接入能力")
					}
				}
			}
			if v.Kind != network.TUN {
				continue
			}
			count++
			var spec network.InterfaceSpec
			if json.Unmarshal(v.Spec, &spec) != nil {
				return errors.New("网卡配置无效")
			}
			if slices.Contains(b.Access.Families, "ipv6") && spec.MTU != packet.IPv6MTU {
				return errors.New("当前 IPv6 包执行器需要 MTU 1280")
			}
			for _, text := range spec.Addresses {
				address, err := netip.ParsePrefix(text)
				if err != nil || !allowed.Allows(address.Addr()) {
					return errors.New("网卡地址不在获准的源范围内")
				}
			}
		}
		if count == 0 {
			return errors.New("缺少受管 TUN")
		}
		return nil
	}
	return errors.New("接入已停止或修订已变化，请重新预览")
}
