package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sort"
	"stunturn/internal/httpx"
	"stunturn/internal/platform/netdomain"
	"stunturn/internal/platform/netns"
	"stunturn/internal/storage"
	"time"
)

type meshDomainsDisk struct {
	Schema  int          `json:"schema"`
	Configs []meshConfig `json:"configs"`
}

func (m *ClientManager) meshDomainFile() string { return m.config.StatePath + ".mesh-domains.json" }
func (m *ClientManager) openMeshDomains() error {
	if m.native.config().Isolated {
		return errors.New("default Mesh cannot silently switch to a namespace")
	}
	m.meshDomains = map[string]*nativeMesh{}
	b, err := os.ReadFile(m.meshDomainFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(b) > 2<<20 {
		return errors.New("isolated Mesh configuration exceeds limit")
	}
	var disk meshDomainsDisk
	if err = json.Unmarshal(b, &disk); err != nil {
		return err
	}
	if disk.Schema != 1 || len(disk.Configs) > 15 {
		return errors.New("unsupported isolated Mesh configuration")
	}
	for _, c := range disk.Configs {
		if c.LocalNode == "" {
			return errors.New("isolated Mesh requires a persisted local identity")
		}
		n := &nativeMesh{status: "stopped"}
		if err = m.validateMeshPlacement(n, c); err != nil {
			return err
		}
		key := meshDomainKey(c.Network, c.Ownership.RoutingDomain)
		if m.meshDomains[key] != nil {
			return errors.New("duplicate isolated Mesh domain")
		}
		n.Config = c
		m.meshDomains[key] = n
	}
	return nil
}
func (m *ClientManager) validateMeshPlacement(n *nativeMesh, c meshConfig) error {
	if n == m.native && c.Isolated {
		return errors.New("请新增隔离网络；宿主 Mesh 不自动迁移")
	}
	if n != m.native {
		if !c.Isolated || !namePattern.MatchString(c.Ownership.RoutingDomain) {
			return errors.New("隔离网络需要固定的路由域")
		}
		if err := m.meshDomainScope(c).Validate(); err != nil {
			return err
		}
		old := n.config()
		if old.LocalNode != "" && old.LocalNode != c.LocalNode {
			return errors.New("隔离网络的本机身份不可更换")
		}
		if old.Network != "" && (old.Network != c.Network || old.Ownership.RoutingDomain != c.Ownership.RoutingDomain) {
			return errors.New("网络与路由域不可更换；请新增网络")
		}
		if c.Forward || len(c.Attachments) > 0 {
			return errors.New("隔离网络不接管宿主接口")
		}
		base := m.native.config()
		if base.Network == c.Network && base.Ownership.RoutingDomain == c.Ownership.RoutingDomain {
			return errors.New("该路由域已由宿主 Mesh 使用")
		}
	}
	m.meshMu.RLock()
	other := m.meshDomains[meshDomainKey(c.Network, c.Ownership.RoutingDomain)]
	m.meshMu.RUnlock()
	if other != nil && other != n {
		return errors.New("该路由域已配置")
	}
	return nil
}
func (m *ClientManager) saveMeshConfig(n *nativeMesh, c meshConfig) error {
	if n == m.native {
		m.meshMu.Lock()
		defer m.meshMu.Unlock()
		if m.meshDomains[meshDomainKey(c.Network, c.Ownership.RoutingDomain)] != nil {
			return errors.New("路由域已由隔离网络使用")
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		if err := storage.WriteJSON(n.file, struct {
			Schema int        `json:"schema"`
			Config meshConfig `json:"config"`
		}{1, c}); err != nil {
			return err
		}
		n.Config = c
		return nil
	}
	if c.LocalNode == "" {
		return errors.New("隔离网络缺少持久本机身份")
	}
	m.meshMu.Lock()
	defer m.meshMu.Unlock()
	base := m.native.config()
	if base.Network == c.Network && base.Ownership.RoutingDomain == c.Ownership.RoutingDomain {
		return errors.New("路由域已由宿主 Mesh 使用")
	}
	key := meshDomainKey(c.Network, c.Ownership.RoutingDomain)
	if old := m.meshDomains[key]; old != nil && old != n {
		return errors.New("路由域已配置")
	}
	if m.meshDomains[key] == nil && len(m.meshDomains) >= 15 {
		return errors.New("最多 15 个隔离网络")
	}
	disk := meshDomainsDisk{Schema: 1}
	for k, other := range m.meshDomains {
		if k != key {
			disk.Configs = append(disk.Configs, other.config())
		}
	}
	disk.Configs = append(disk.Configs, c)
	sortMeshConfigs(disk.Configs)
	if err := storage.WriteJSON(m.meshDomainFile(), disk); err != nil {
		return err
	}
	if m.meshDomains == nil {
		m.meshDomains = map[string]*nativeMesh{}
	}
	n.mu.Lock()
	n.Config = c
	n.mu.Unlock()
	m.meshDomains[key] = n
	return nil
}
func sortMeshConfigs(c []meshConfig) {
	sort.Slice(c, func(i, j int) bool {
		return meshDomainKey(c[i].Network, c[i].Ownership.RoutingDomain) < meshDomainKey(c[j].Network, c[j].Ownership.RoutingDomain)
	})
}
func (n *nativeMesh) domainRef() *netns.Ref {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.domain == nil {
		return nil
	}
	ref := *n.domain
	return &ref
}
func (m *ClientManager) meshDomainID(c meshConfig) string {
	return m.meshDomainScope(c).Key()
}

func (m *ClientManager) meshDomainScope(c meshConfig) netns.Scope {
	node := c.LocalNode
	if node == "" {
		node = m.snapshot().NodeID
	}
	return netns.Scope{Network: c.Network, Node: node, Domain: c.Ownership.RoutingDomain}
}
func (m *ClientManager) findMeshDomain(id string) *nativeMesh {
	for _, n := range m.meshRuntimes() {
		if n != m.native && m.meshDomainID(n.config()) == id {
			return n
		}
	}
	return nil
}
func (m *ClientManager) meshDomainsAPI(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" && r.Method == "GET" {
		out := []map[string]any{}
		for _, n := range m.meshRuntimes() {
			if n == m.native {
				continue
			}
			n.mu.Lock()
			view := map[string]any{"id": m.meshDomainID(n.Config), "config": n.Config, "state": n.status, "error": n.error, "dns_error": n.dnsError, "namespace": n.domain}
			if n.router != nil {
				view["traffic"] = n.router.Metrics()
			}
			n.mu.Unlock()
			m.meshSessionState(view)
			out = append(out, view)
		}
		var available struct {
			Available bool `json:"available"`
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		err := netdomain.Manage(ctx, m.config.NetworkSocket, "list", nil, &available)
		httpx.Reply(w, 200, map[string]any{"domains": out, "available": err == nil && available.Available, "maximum": 15})
		return
	}
	var n *nativeMesh
	if id == "" && r.Method == "POST" {
		n = &nativeMesh{status: "stopped"}
	} else {
		n = m.findMeshDomain(id)
	}
	if n == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == "DELETE" {
		n.editMu.Lock()
		defer n.editMu.Unlock()
		if err := m.removeMeshDomain(r.Context(), n); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		http.Error(w, "unsupported Mesh domain action", 405)
		return
	}
	op := r.URL.Query().Get("operation")
	if op != "" && op != "plan" {
		http.Error(w, "unsupported Mesh domain operation", 400)
		return
	}
	r.SetPathValue("operation", op)
	m.meshAPIFor(w, r, n)
}
func (m *ClientManager) removeMeshDomain(ctx context.Context, n *nativeMesh) error {
	c := n.config()
	n.mu.Lock()
	stopped := !n.Config.Enabled && n.status == "stopped" && n.router == nil && n.error == ""
	n.mu.Unlock()
	if !stopped {
		return errors.New("请先停用网络并等待资源撤回")
	}
	ref, err := m.findManagedDomain(ctx, c)
	if err != nil {
		return err
	}
	if ref != nil {
		if err = netdomain.Manage(ctx, m.config.NetworkSocket, "remove", ref, nil); err != nil {
			return err
		}
	}
	m.meshMu.Lock()
	defer m.meshMu.Unlock()
	disk := meshDomainsDisk{Schema: 1, Configs: []meshConfig{}}
	key := meshDomainKey(c.Network, c.Ownership.RoutingDomain)
	if m.meshDomains[key] != n {
		return errors.New("隔离网络已变更")
	}
	for k, other := range m.meshDomains {
		if k != key {
			disk.Configs = append(disk.Configs, other.config())
		}
	}
	sortMeshConfigs(disk.Configs)
	if err = storage.WriteJSON(m.meshDomainFile(), disk); err != nil {
		return err
	}
	delete(m.meshDomains, key)
	return nil
}
