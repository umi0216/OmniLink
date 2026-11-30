package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/storage"
	"stunturn/internal/transport/frame"
	"sync"
	"time"
)

type frameConfig struct {
	Enabled      bool                     `json:"enabled"`
	Ownership    model.FrameAuthorization `json:"ownership"`
	Addresses    []string                 `json:"addresses"`
	Interface    string                   `json:"interface"`
	Table        int                      `json:"table"`
	AutoConnect  bool                     `json:"auto_connect"`
	Path         string                   `json:"path"`
	Networks     []string                 `json:"networks"`
	Families     []string                 `json:"families"`
	Ports        model.PortSet            `json:"ports"`
	BroadcastPPS int                      `json:"broadcast_pps"`
}
type frameLocalState struct {
	State    string `json:"state"`
	Error    string `json:"error,omitempty"`
	Revision string `json:"revision,omitempty"`
	Links    int    `json:"links"`
	Dropped  uint64 `json:"dropped"`
}
type frameNetworks struct {
	mu               sync.Mutex
	file             string
	configs          []frameConfig
	switches         map[string]*frame.Switch
	states           map[string]frameLocalState
	declarationError string
}

func openFrameNetworks(file string) (*frameNetworks, error) {
	n := &frameNetworks{file: file, switches: map[string]*frame.Switch{}, states: map[string]frameLocalState{}}
	b, e := os.ReadFile(file)
	if errors.Is(e, os.ErrNotExist) {
		return n, nil
	}
	if e != nil {
		return nil, e
	}
	var d struct {
		Schema  int           `json:"schema"`
		Configs []frameConfig `json:"configs"`
	}
	if e = json.Unmarshal(b, &d); e != nil {
		return nil, e
	}
	if d.Schema != 1 || len(d.Configs) > 8 {
		return nil, errors.New("invalid frame configuration")
	}
	n.configs = d.Configs
	return n, nil
}
func (n *frameNetworks) snapshot() []frameConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	b, _ := json.Marshal(n.configs)
	var out []frameConfig
	_ = json.Unmarshal(b, &out)
	return out
}
func framePolicy(c frameConfig) model.FramePolicy {
	return model.FramePolicy{Targets: c.Ownership, Networks: c.Networks, Families: c.Families, Ports: c.Ports, BroadcastPPS: c.BroadcastPPS}
}
func validateFrameConfig(c frameConfig, s *resourceState, node string, now time.Time) (model.FrameSourcePolicy, error) {
	var empty model.FrameSourcePolicy
	if s == nil || s.Schema < 6 || len(c.Ownership.Allocations) != 1 || !connectivity.ValidMode(c.Path) || !regexp.MustCompile(`^ol-[a-z0-9-]{1,12}$`).MatchString(c.Interface) || c.Table < 20000 || c.Table > 29000 {
		return empty, errors.New("需要二层域、一个 MAC 和独立 TAP/路由表")
	}
	p, e := model.ResolveFrameSources(s.Network, node, &c.Ownership, s.BridgeDomains, s.MACs, s.Addresses)
	if e != nil || !p.ExpiresAt.After(now) {
		return empty, errors.New("MAC/IP 授权不可用")
	}
	if e = framePolicy(c).Validate(); e != nil {
		return empty, e
	}
	if len(c.Addresses) == 0 || len(c.Addresses) > 16 {
		return empty, errors.New("请选择 1–16 个虚拟 IP")
	}
	allowed, _ := model.ParseSourceSet(p.Sources[0].IPs.Prefixes)
	for i, value := range c.Addresses {
		a, e := netip.ParsePrefix(value)
		if e != nil || a.String() != value || a.Bits() != a.Addr().BitLen() || !allowed.Allows(a.Addr()) || slices.Contains(c.Addresses[:i], value) {
			return empty, errors.New("TAP 地址超出获准范围")
		}
	}
	return p, nil
}
func frameLocalScope(c frameConfig, p PeerRule, node string) error {
	local := p.FrameSources
	if p.Provider == node {
		local = p.FrameTargets
	}
	if !c.Enabled || local == nil || local.Domain.Ref != c.Ownership.Domain || len(local.Sources) != 1 || len(c.Ownership.Allocations) != 1 || local.Sources[0].Allocation.Ref != c.Ownership.Allocations[0] {
		return errors.New("会话不属于本机二层配置")
	}
	if p.Execution == nil || p.Execution.Pipeline == nil {
		return errors.New("二层执行能力缺失")
	}
	for _, v := range p.Execution.Pipeline.Networks {
		if !slices.Contains(c.Networks, v) {
			return errors.New("会话超出本机协议选择")
		}
	}
	for _, v := range p.Execution.Pipeline.Families {
		if !slices.Contains(c.Families, v) {
			return errors.New("会话超出本机地址族选择")
		}
	}
	return nil
}
func (m *ClientManager) frameConfiguration(p PeerRule) (frameConfig, error) {
	node := m.snapshot().NodeID
	if m.frames != nil {
		m.frames.mu.Lock()
		defer m.frames.mu.Unlock()
		// Config generations are replaced atomically and never mutated in place.
		// Per-frame admission must not JSON-copy every configured segment.
		for _, c := range m.frames.configs {
			if frameLocalScope(c, p, node) == nil {
				return c, nil
			}
		}
	}
	return frameConfig{}, errors.New("二层网络未启用")
}

func (m *ClientManager) frameCurrent(p PeerRule) error {
	if !m.roles.Has("bridge") || p.Protocol != "ethernet" || p.FrameSources == nil || p.FrameTargets == nil || p.ServicePolicy == nil || p.ServicePolicy.Frame == nil {
		return errors.New("二层授权不可用")
	}
	if _, e := m.frameConfiguration(p); e != nil {
		return e
	}
	if p.Provider == m.snapshot().NodeID {
		s, e := m.authorizedPeerService(p)
		if e != nil {
			return e
		}
		if model.Digest(s.Frame) != model.Digest(p.ServicePolicy.Frame) {
			return errors.New("二层服务策略已变更")
		}
		return nil
	}
	return m.checkConsumerGrant(p)
}
func (m *ClientManager) framesAPI(w http.ResponseWriter, r *http.Request) {
	n := m.frames
	if r.Method == "GET" {
		n.mu.Lock()
		defer n.mu.Unlock()
		states := map[string]frameLocalState{}
		for id, s := range n.states {
			if sw := n.switches[id]; sw != nil {
				s.Links = sw.Links()
				s.Dropped = sw.Dropped()
			}
			states[id] = s
		}
		httpx.Reply(w, 200, map[string]any{"configs": n.configs, "states": states, "node_id": m.snapshot().NodeID, "enabled": m.roles.Has("bridge") && m.config.NetworkSocket != "", "declaration_error": n.declarationError})
		return
	}
	if !m.roles.Has("bridge") || m.config.NetworkSocket == "" {
		httpx.Error(w, 409, errors.New("需要 Bridge 角色和网络助手"))
		return
	}
	var in struct {
		Configs []frameConfig `json:"configs"`
	}
	if e := httpx.Decode(w, r, &in); e != nil {
		httpx.Error(w, 400, e)
		return
	}
	if len(in.Configs) > 8 {
		httpx.Error(w, 400, errors.New("最多 8 个二层域"))
		return
	}
	m.bindings.mu.Lock()
	var e error
	seenDomain := map[model.ResourceRef]bool{}
	seenInterface := map[string]bool{}
	seenTable := map[int]bool{}
	for _, c := range in.Configs {
		if seenDomain[c.Ownership.Domain] || seenInterface[c.Interface] || seenTable[c.Table] {
			e = errors.New("二层域、网卡或路由表重复")
			break
		}
		seenDomain[c.Ownership.Domain] = true
		seenInterface[c.Interface] = true
		seenTable[c.Table] = true
		if !c.Enabled {
			continue
		}
		if !m.bindings.lease.Valid(time.Now()) {
			e = errors.New("授权缓存失效")
			break
		}
		if _, e = validateFrameConfig(c, m.bindings.view, m.snapshot().NodeID, time.Now()); e != nil {
			break
		}
	}
	m.bindings.mu.Unlock()
	if e != nil {
		httpx.Error(w, 409, e)
		return
	}
	if r.PathValue("operation") == "plan" {
		var previews []any
		var status struct {
			Transactions []network.Status `json:"transactions"`
		}
		if e := m.meshHelper(r.Context(), "status", nil, &status); e != nil {
			httpx.Error(w, 409, e)
			return
		}
		for _, c := range in.Configs {
			if !c.Enabled {
				continue
			}
			request, _, e := m.frameRequest(c)
			if e != nil && !errors.Is(e, errFramePeers) {
				httpx.Error(w, 409, e)
				return
			}
			rebuild, active := false, false
			for _, v := range status.Transactions {
				if v.Owner == request.Owner {
					active = true
					rebuild = v.AppliedRevision != request.Revision
					if v.Error != "" {
						httpx.Error(w, 409, errors.New(v.Error))
						return
					}
				}
			}
			if e == nil && !active {
				var plan network.Plan
				if e = m.meshHelper(r.Context(), "plan", request, &plan); e != nil {
					httpx.Error(w, 409, e)
					return
				}
			}
			previews = append(previews, map[string]any{"request": request, "waiting": errorText(e), "reconcile_required": rebuild})
		}
		httpx.Reply(w, 200, map[string]any{"preview_only": true, "plans": previews})
		return
	}

	if r.PathValue("operation") != "" {
		httpx.Error(w, 404, errors.New("unknown frame operation"))
		return
	}
	n.mu.Lock()
	e = storage.WriteJSON(n.file, struct {
		Schema  int           `json:"schema"`
		Configs []frameConfig `json:"configs"`
	}{1, in.Configs})
	if e == nil {
		n.configs = in.Configs
	}
	n.mu.Unlock()
	if e != nil {
		httpx.Error(w, 500, e)
		return
	}
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func errorText(e error) string {
	if e != nil {
		return e.Error()
	}
	return ""
}

// Frame publication uses the same generic resource API and local declaration store.
func (m *ClientManager) framePublications(ctx context.Context, configs []frameConfig) error {
	node := m.snapshot().NodeID
	wanted := map[string]model.Service{}
	for _, c := range configs {
		if c.Enabled {
			p := framePolicy(c)
			id := resourceRefID(c.Ownership.Domain.Network, "frame-local", node+"\x00"+c.Ownership.Domain.ID)
			wanted[id] = model.Service{ID: id, Name: "L2 " + c.Interface, Kind: "frame", Enabled: true, Frame: &p}
		}
	}
	m.peering.mu.Lock()
	next := slices.Clone(m.peering.services)
	for i, s := range next {
		if s.Frame == nil || s.ID != resourceRefID(s.Frame.Targets.Domain.Network, "frame-local", node+"\x00"+s.Frame.Targets.Domain.ID) {
			continue
		}
		if new, ok := wanted[s.ID]; ok {
			next[i] = new
			delete(wanted, s.ID)
		} else {
			next[i].Enabled = false
		}
	}
	for _, c := range configs {
		id := resourceRefID(c.Ownership.Domain.Network, "frame-local", node+"\x00"+c.Ownership.Domain.ID)
		if s, ok := wanted[id]; ok {
			next = append(next, s)
		}
	}
	if len(next) > 64 {
		m.peering.mu.Unlock()
		return errors.New("服务声明容量已满")
	}
	if model.Digest(next) != model.Digest(m.peering.services) {
		if e := storage.WriteJSON(m.peering.file, next); e != nil {
			m.peering.mu.Unlock()
			return e
		}
		m.peering.services = next
	}
	m.peering.mu.Unlock()
	for _, s := range next {
		if !s.Enabled || s.Frame == nil {
			continue
		}
		def, e := publishedDefinition(s.Frame.Targets.Domain.Network, node, s)
		if e != nil {
			return e
		}
		m.bindings.mu.Lock()
		var found publishedService
		var ok bool
		if m.bindings.view != nil {
			found, ok = m.bindings.view.service(def.Ref)
		}
		valid := m.bindings.lease.Valid(time.Now())
		m.bindings.mu.Unlock()
		if !valid {
			return errors.New("等待二层权威状态")
		}
		if ok {
			if found.Revoked {
				return errors.New("二层服务版本已撤销")
			}
			continue
		}
		if _, e = m.resourceRequest(ctx, "POST", "/node-api/resources/services", publishRequest{ID: resourceRefID(def.Ref.Network, "frame-publish", model.Digest(def)), Service: s}); e != nil {
			return e
		}
	}
	return nil
}
