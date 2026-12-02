package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/mesh"
	"stunturn/internal/model"
	"stunturn/internal/platform/netdomain"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"stunturn/internal/platform/tun"
	"stunturn/internal/storage"
	"stunturn/internal/transport/pathquality"
	"stunturn/internal/transport/qos"
	"stunturn/internal/transport/transit"
)

type meshConfig struct {
	RouteCache       bool                      `json:"route_cache,omitempty"`
	Transit          bool                      `json:"transit,omitempty"`
	AdaptiveMTU      bool                      `json:"adaptive_mtu,omitempty"`
	IPv6Options      bool                      `json:"ipv6_options,omitempty"`
	Isolated         bool                      `json:"isolated,omitempty"`
	LocalNode        string                    `json:"local_node,omitempty"`
	ErrorFeedback    bool                      `json:"error_feedback,omitempty"`
	Standbys         []meshStandby             `json:"standbys,omitempty"`
	PathSelection    pathquality.Config        `json:"path_selection,omitempty"`
	RoutePreferences []mesh.Preference         `json:"route_preferences,omitempty"`
	QoS              qos.Config                `json:"qos,omitempty"`
	Profile          string                    `json:"profile,omitempty"`
	Attachments      []meshAttachment          `json:"attachments,omitempty"`
	Enabled          bool                      `json:"enabled"`
	Network          string                    `json:"network"`
	Ownership        model.SourceAuthorization `json:"ownership"`
	Addresses        []string                  `json:"addresses"`
	Interface        string                    `json:"interface"`
	Table            int                       `json:"table"`
	Forward          bool                      `json:"forward_subnets"`
	AutoConnect      bool                      `json:"auto_connect"`
	Path             string                    `json:"path"`
	Networks         []string                  `json:"networks"`
	Ports            model.PortSet             `json:"ports"`
	DNS              string                    `json:"dns,omitempty"`
}
type nativeMesh struct {
	transit        *transit.Hub
	editMu         sync.Mutex
	mu             sync.Mutex
	file           string
	Config         meshConfig
	router         *mesh.Router
	activeRevision string
	error          string
	status         string
	dnsError       string
	domain         *netns.Ref
}

func openNativeMesh(file string) (*nativeMesh, error) {
	n := &nativeMesh{file: file, status: "stopped"}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return n, nil
	}
	if err != nil {
		return nil, err
	}
	var disk struct {
		Schema int        `json:"schema"`
		Config meshConfig `json:"config"`
	}
	if err = json.Unmarshal(b, &disk); err != nil {
		return nil, err
	}
	if disk.Schema != 1 {
		return nil, errors.New("unsupported Mesh configuration")
	}
	n.Config = disk.Config
	return n, nil
}
func (n *nativeMesh) config() meshConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	b, _ := json.Marshal(n.Config)
	var c meshConfig
	json.Unmarshal(b, &c)
	return c
}
func meshOwner(c meshConfig, node string) network.Owner {
	if c.Isolated && c.LocalNode != "" {
		node = c.LocalNode
	}
	return network.Owner{Network: c.Network, Node: node, Binding: "mesh-" + c.Ownership.RoutingDomain}
}
func meshBindingID(network, consumer string, grant model.ResourceRef) string {
	return resourceRefID(network, "mesh-auto", consumer+"\x00"+model.Digest(grant))
}
func (m *ClientManager) meshService(c meshConfig) model.Service {
	return model.Service{ID: resourceRefID(c.Network, "mesh-local", m.snapshot().NodeID+"\x00"+c.Ownership.RoutingDomain), Name: "Mesh " + c.Ownership.RoutingDomain, Kind: "network", Enabled: true, Network: &model.NetworkPolicy{Targets: c.Ownership, Networks: c.Networks, Ports: c.Ports}}
}
func validateMeshConfig(c meshConfig, state *resourceState, node string, now time.Time) error {
	if c.Isolated && c.LocalNode != "" && c.LocalNode != node {
		return errors.New("隔离网络属于之前的节点身份，请停用并重新配置")
	}
	if c.Isolated && (c.Forward || len(c.Attachments) != 0) {
		return errors.New("隔离网络不隐式接管宿主接口或跨域转发")
	}
	if err := validateMeshStandbys(c); err != nil {
		return err
	}
	if err := c.PathSelection.Validate(); err != nil {
		return err
	}
	if err := mesh.ValidatePreferences(c.RoutePreferences); err != nil {
		return err
	}
	for _, p := range c.RoutePreferences {
		if p.Profile != "" && p.Profile != connectivity.StreamWireGuardProfile && !connectivity.IsNativePacketProfile(p.Profile) {
			return errors.New("unsupported route preference carrier")
		}
	}
	if err := c.QoS.Validate(); err != nil {
		return err
	}
	if (c.Profile != "" && c.Profile != connectivity.StreamWireGuardProfile && !connectivity.IsNativePacketProfile(c.Profile)) || state == nil || state.Schema < 5 || state.Network != c.Network || !namePattern.MatchString(c.Ownership.RoutingDomain) || !connectivity.ValidMode(c.Path) {
		return errors.New("Mesh 需要有效网络、路由域和路径策略")
	}
	policy, err := model.ResolveSources(c.Network, node, &c.Ownership, state.Addresses)
	if err != nil || !policy.ExpiresAt.After(now) {
		return errors.New("Mesh 地址归属不可用")
	}
	if len(c.Addresses) == 0 || len(c.Addresses) > 16 {
		return errors.New("请选择 1–16 个本机虚拟 IP")
	}
	set, _ := model.ParseSourceSet(policy.Prefixes)
	seen := map[string]bool{}
	for _, v := range c.Addresses {
		p, e := netip.ParsePrefix(v)
		if e != nil || p.Bits() != p.Addr().BitLen() || v != p.String() || !set.Allows(p.Addr()) || seen[v] {
			return errors.New("虚拟接口需要获准的唯一 /32 或 /128 地址")
		}
		seen[v] = true
	}
	if !regexp.MustCompile(`^ol-[a-z0-9-]{1,12}$`).MatchString(c.Interface) {
		return errors.New("接口名需以 ol- 开头，最长 15 字符")
	}
	if c.Table < 20000 || c.Table > 29000 {
		return errors.New("Mesh 路由表范围 20000–29000")
	}
	p := model.NetworkPolicy{Targets: c.Ownership, Networks: c.Networks, Ports: c.Ports}
	if err := p.Validate(); err != nil {
		return err
	}
	if err := validateMeshAttachments(c, policy.Prefixes); err != nil {
		return err
	}
	return validateMeshDNS(c.DNS)
}
func (m *ClientManager) meshAPI(w http.ResponseWriter, r *http.Request) {
	m.meshAPIFor(w, r, m.native)
}
func (m *ClientManager) meshAPIFor(w http.ResponseWriter, r *http.Request, n *nativeMesh) {
	if r.Method == "GET" {
		n.mu.Lock()
		view := map[string]any{"config": n.Config, "state": n.status, "error": n.error, "revision": n.activeRevision, "links": 0, "dns_error": n.dnsError}
		if n.domain != nil {
			view["namespace"] = *n.domain
		}
		if n.router != nil {
			view["links"] = n.router.Links()
			view["traffic"] = n.router.Metrics()
			view["routes"] = n.router.Routes()
		}
		n.mu.Unlock()
		m.meshSessionState(view)
		view["ipsec_available"] = m.ipsecAvailable.Load()
		view["node_id"] = m.snapshot().NodeID
		view["names"] = m.meshNamesFor(n.config())
		httpx.Reply(w, 200, view)
		return
	}
	n.editMu.Lock()
	defer n.editMu.Unlock()
	var c meshConfig
	if err := httpx.Decode(w, r, &c); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if n != m.native {
		owner := n.config().LocalNode
		if owner == "" {
			owner = m.snapshot().NodeID
		}
		if c.LocalNode != "" && c.LocalNode != owner {
			httpx.Error(w, 409, errors.New("不可更换隔离网络的本机身份"))
			return
		}
		c.LocalNode = owner
	}
	if err := m.validateMeshPlacement(n, c); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	if m.config.NetworkSocket == "" || !m.roles.Has("router") {
		httpx.Error(w, 409, errors.New("需要 Router 能力和网络助手"))
		return
	}
	if c.Enabled {
		if c.Isolated {
			if err := netdomain.Manage(r.Context(), m.config.NetworkSocket, "list", nil, nil); err != nil {
				httpx.Error(w, 409, err)
				return
			}
		}
		needsIPsec := c.Profile == connectivity.NativeIPsecProfile
		for _, p := range c.Standbys {
			needsIPsec = needsIPsec || p.Profile == connectivity.NativeIPsecProfile
		}
		if needsIPsec && !m.ipsecAvailable.Load() {
			httpx.Error(w, 409, errors.New("本机 IPsec 执行器未启用"))
			return
		}
		m.bindings.mu.Lock()
		valid := m.bindings.lease.Valid(time.Now())
		err := validateMeshConfig(c, m.bindings.view, m.snapshot().NodeID, time.Now())
		m.bindings.mu.Unlock()
		if err != nil || !valid {
			if err == nil {
				err = errors.New("授权缓存失效")
			}
			httpx.Error(w, 409, err)
			return
		}
		// A preview compiles trusted ownership and current grants, never browser ACLs.
		if err := m.checkMeshSiteCapabilities(r.Context(), c); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		req, _, err := m.meshRequest(c)
		if err != nil && !strings.Contains(err.Error(), "等待已授权对端") {
			httpx.Error(w, 409, err)
			return
		}
		if r.PathValue("operation") == "plan" {
			rebuild := false
			pendingEnvironment := c.Isolated && n.domainRef() == nil
			if err == nil && !pendingEnvironment {
				var status struct {
					Transactions []network.Status `json:"transactions"`
				}
				if e := m.meshRuntimeHelper(r.Context(), n, "status", nil, &status); e != nil {
					httpx.Error(w, 409, e)
					return
				}
				active := false
				for _, s := range status.Transactions {
					if s.Owner == req.Owner {
						active = true
						rebuild = s.AppliedRevision != req.Revision
						if s.Error != "" {
							httpx.Error(w, 409, errors.New(s.Error))
							return
						}
					}
				}
				// A live transaction is not a new plan. Preview the authorized
				// diff without withdrawing it; reconcile rechecks the kernel
				// after releasing old owned resources, before any replacement.
				if !active {
					var plan network.Plan
					if e := m.meshRuntimeHelper(r.Context(), n, "plan", req, &plan); e != nil {
						httpx.Error(w, 409, e)
						return
					}
				}
			}
			httpx.Reply(w, 200, map[string]any{"config": c, "request": req, "preview_only": true, "reconcile_required": rebuild, "waiting_for_peers": err != nil, "network_environment_pending": pendingEnvironment, "return_routes": meshLANReturns(req)})
			return
		}
	}
	if r.PathValue("operation") == "plan" {
		httpx.Reply(w, 200, map[string]any{"config": c, "preview_only": true})
		return
	}
	if r.PathValue("operation") != "" {
		httpx.Error(w, 404, errors.New("unknown Mesh operation"))
		return
	}
	err := m.saveMeshConfig(n, c)
	if err != nil {
		httpx.Error(w, 500, err)
		return
	}
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

// Reconcile local intent to ordinary ServiceDefinition/AccessBinding resources.
// It cannot manufacture grants. Automatic connections only consume valid grants.
func (m *ClientManager) meshBindings(c meshConfig) error {
	if err := validateMeshStandbys(c); err != nil {
		return err
	}
	otherDomains := m.otherMeshDomains(c)
	s := m.bindings
	node := m.snapshot().NodeID
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.view == nil || !s.lease.Valid(time.Now()) {
		return errors.New("Mesh authorization unavailable")
	}
	wanted := map[string]model.AccessBinding{}
	if c.Enabled && c.AutoConnect {
		for _, g := range s.view.Grants {
			service, ok := s.view.service(g.Service)
			if !ok || service.Definition.Network == nil || g.Consumer != node || service.Definition.Network.Targets.RoutingDomain != c.Ownership.RoutingDomain || g.Scope == nil {
				continue
			}
			choices := append([]meshStandby{{Profile: canonicalMeshProfile(c.Profile), Path: c.Path}}, c.Standbys...)
			for i, choice := range choices {
				id := meshBindingID(c.Network, node, g.Ref)
				if i > 0 {
					id = meshStandbyBindingID(c.Network, node, g.Ref, choice)
				}
				b := model.AccessBinding{Schema: 1, Name: service.Definition.Name, Ref: model.ResourceRef{Network: c.Network, ID: id}, Grant: g.Ref, Consumer: node, Access: model.AccessSpec{Mode: "mesh", Protocol: "ip-native", Networks: g.Scope.Networks, Families: g.Scope.Families, Adapters: []string{connectivity.NativePacketAdapter}}, Profile: "omnilink-wireguard-v1", PathPolicy: choice.Path, Enabled: true}
				if c.ErrorFeedback {
					b.Access.PacketFeatures = []string{connectivity.EndpointICMPFeedback}
				}
				if c.IPv6Options {
					b.Access.PacketFeatures = append(b.Access.PacketFeatures, connectivity.IPv6BoundedOptions)
				}
				if c.AdaptiveMTU && choice.Profile == connectivity.NativeWireGuardProfile {
					b.Access.PacketFeatures = append(b.Access.PacketFeatures, connectivity.AdaptiveDatagramMTU)
				}
				if connectivity.IsNativePacketProfile(choice.Profile) {
					b.Profile = choice.Profile
					b.Access.Adapters = nil
				}
				b.Ref.Revision = model.Digest([]any{b.Grant, b.Access, b.PathPolicy})
				if b.Profile != connectivity.StreamWireGuardProfile {
					b.Ref.Revision = model.Digest([]any{b.Grant, b.Access, b.PathPolicy, b.Profile})
				}
				if p, err := s.plan(b); err == nil && nativeLocalScope(c, p, node) == nil {
					wanted[id] = b
				}
			}
		}
	}
	next := s.disk
	next.Bindings = nil
	for _, b := range s.disk.Bindings {
		if isManagedMeshBinding(b, node) && !otherDomains[bindingRoutingDomain(s.view, b)] {
			continue
		}
		next.Bindings = append(next.Bindings, b)
		if b.Enabled && b.Access.Mode == "mesh" {
			for id, auto := range wanted {
				if auto.Grant == b.Grant {
					delete(wanted, id)
				}
			}
		}
	}
	ids := make([]string, 0, len(wanted))
	for id := range wanted {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		next.Bindings = append(next.Bindings, wanted[id])
	}
	// Independent domains must converge on one order rather than each moving
	// its own bindings to the tail and rewriting the shared store every tick.
	sort.Slice(next.Bindings, func(i, j int) bool { return next.Bindings[i].Ref.ID < next.Bindings[j].Ref.ID })
	if len(next.Bindings) > 16 {
		return errors.New("Mesh exceeds local binding capacity")
	}
	if model.Digest(next.Bindings) == model.Digest(s.disk.Bindings) {
		return nil
	}
	next.Schema = 1
	next.Network = s.view.Network
	next.Consumer = node
	if err := storage.WriteJSON(s.path, next); err != nil {
		return err
	}
	s.disk = next
	select {
	case m.peering.wake <- struct{}{}:
	default:
	}
	return nil
}
func (m *ClientManager) meshRequest(c meshConfig) (network.Request, time.Time, error) {
	node := m.snapshot().NodeID
	var r network.Request
	rules, until, err := m.meshPolicySnapshot(c)
	if err != nil {
		return r, until, err
	}
	r = network.Request{Mesh: true, KernelGuard: true, Owner: meshOwner(c, node)}
	encode := func(k network.Kind, id string, v any) network.Resource {
		b, _ := json.Marshal(v)
		return network.Resource{Kind: k, ID: id, Spec: b}
	}
	r.Resources = append(r.Resources, encode(network.TUN, "interface", network.InterfaceSpec{Name: c.Interface, MTU: 1280, Addresses: c.Addresses, Forward: c.Forward}))
	guard := network.GuardSpec{Interface: c.Interface, Forwarding: &c.Forward, PostDNAT: true}
	remote := map[string]bool{}
	for _, p := range rules {
		if p.Protocol != "route" || p.Sources == nil || p.Targets == nil || p.Sources.RoutingDomain != c.Ownership.RoutingDomain {
			continue
		}
		if p.Sources.ExpiresAt.Before(until) {
			until = p.Sources.ExpiresAt
		}
		if p.Targets.ExpiresAt.Before(until) {
			until = p.Targets.ExpiresAt
		}
		direction := "consumer"
		prefixes := p.Targets.Prefixes
		if p.Provider == node {
			direction = "provider"
			prefixes = p.Sources.Prefixes
		}
		for _, prefix := range prefixes {
			remote[prefix] = true
		}
		guard.Policies = append(guard.Policies, network.GuardSpec{IPv6Options: slices.Contains(p.Execution.Pipeline.Features, connectivity.IPv6BoundedOptions), ErrorFeedback: slices.Contains(p.Execution.Pipeline.Features, connectivity.EndpointICMPFeedback), Direction: direction, Sources: p.Sources.Prefixes, Destinations: p.Targets.Prefixes, Networks: p.Execution.Pipeline.Networks, Ports: p.ServicePolicy.Network.Ports.Values})
	}
	// Canonical semantic order: binding IDs and connection path revisions do
	// not change an otherwise identical kernel policy.
	sort.Slice(guard.Policies, func(i, j int) bool { return model.Digest(guard.Policies[i]) < model.Digest(guard.Policies[j]) })
	unique := guard.Policies[:0]
	for _, policy := range guard.Policies {
		if len(unique) == 0 || model.Digest(unique[len(unique)-1]) != model.Digest(policy) {
			unique = append(unique, policy)
		}
	}
	guard.Policies = unique
	// A zero-scope Mesh is kept stopped, rather than installing a permissive guard.
	if len(guard.Policies) == 0 {
		return r, until, errors.New("等待已授权对端接入")
	}
	r.Resources = append(r.Resources, encode(network.Firewall, "mesh-guard", guard))
	destinations := make([]string, 0, len(remote))
	for p := range remote {
		destinations = append(destinations, p)
	}
	sort.Strings(destinations)
	routes := network.RouteSpec{Table: c.Table}
	for _, dst := range destinations {
		p, e := netip.ParsePrefix(dst)
		if e != nil {
			return r, until, e
		}
		source := ""
		for _, a := range c.Addresses {
			v, _ := netip.ParsePrefix(a)
			if v.Addr().Is6() == p.Addr().Is6() {
				source = v.Addr().String()
				break
			}
		}
		if source == "" {
			return r, until, errors.New("缺少对应地址族的本机虚拟 IP")
		}
		for _, a := range c.Addresses {
			v, _ := netip.ParsePrefix(a)
			if p.Contains(v.Addr()) {
				return r, until, errors.New("对端路由与本机虚拟 IP 重叠")
			}
		}
		routes.Routes = append(routes.Routes, network.RouteEntry{Destination: dst, Interface: c.Interface, Source: source, Metric: 10}, network.RouteEntry{Destination: dst, Blackhole: true, Metric: 32760})
	}
	r.Resources = append(r.Resources, encode(network.Route, "mesh-routes", routes))
	for i, dst := range destinations {
		r.Resources = append(r.Resources, encode(network.Rule, fmt.Sprintf("mesh-rule-%d", i), network.RuleSpec{Mesh: true, Destination: dst, Table: c.Table, Priority: c.Table + i}))
	}
	r.Resources = append(r.Resources, meshForwardingResources(c, guard)...)
	r.Resources = append(r.Resources, meshNATResources(c, guard)...)
	r.Revision = model.Digest([]any{r.Owner, r.Resources})
	return r, until, nil
}
func (m *ClientManager) meshHelper(ctx context.Context, action string, input, output any) error {
	var body *bytes.Reader
	if input != nil {
		b, _ := json.Marshal(input)
		body = bytes.NewReader(b)
	} else {
		body = bytes.NewReader(nil)
	}
	method := "POST"
	if action == "status" {
		method = "GET"
	}
	code, b, err := network.Forward(ctx, m.config.NetworkSocket, method, action, body)
	if err != nil {
		return err
	}
	if code != 200 {
		var v struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &v)
		return fmt.Errorf("network helper: %s", v.Error)
	}
	if output != nil {
		return json.Unmarshal(b, output)
	}
	return nil
}
func (m *ClientManager) maintainMeshRuntime(ctx context.Context, n *nativeMesh) {
	if m.config.NetworkSocket == "" {
		return
	}
	dnsCtx, stopDNS := context.WithCancel(ctx)
	dnsDone := make(chan struct{})
	go func() { defer close(dnsDone); m.maintainMeshDNSRuntime(dnsCtx, n) }()
	defer func() { stopDNS(); <-dnsDone }()
	var router *mesh.Router
	var routerDone chan error
	var active network.Status
	closeRouter := func() {
		n.mu.Lock()
		n.router = nil
		n.activeRevision = ""
		n.mu.Unlock()
		if router != nil {
			router.Close()
			<-routerDone
			router = nil
		}
	}
	recover := func() error {
		closeRouter()
		if active.Transaction == "" {
			return nil
		}
		ref := network.TransactionRef{Owner: active.Owner, Transaction: active.Transaction}
		_ = m.meshRuntimeHelper(context.WithoutCancel(ctx), n, "lease", network.GuardLease{TransactionRef: ref}, nil)
		if err := m.meshRuntimeHelper(context.WithoutCancel(ctx), n, "recover", ref, nil); err != nil {
			return err
		}
		active = network.Status{}
		return nil
	}
	defer recover()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		c := n.config()
		// Retained intents keep their original local identity after forgetting
		// enrollment. Discover only that exact scope for safe cleanup, never
		// create resources under a new or missing identity.
		if c.Isolated && n.domainRef() == nil {
			if ref, e := m.findManagedDomain(ctx, c); e == nil && ref != nil {
				n.mu.Lock()
				n.domain = ref
				n.mu.Unlock()
			}
		}
		if router != nil {
			router.SetRouteCache(c.RouteCache)
			_ = router.SetPreferences(c.RoutePreferences)
			_ = router.SetSelection(c.PathSelection)
		}
		if router != nil && router.QoS() != c.QoS.Normalized() {
			closeRouter()
		}
		err := m.meshPublication(ctx, c)
		if err == nil {
			err = m.meshBindings(c)
		}
		if c.Isolated && err == nil {
			var ref *netns.Ref
			ref, err = m.ensureMeshDomain(ctx, c)
			if err == nil {
				old := n.domainRef()
				if old != nil && (ref == nil || *old != *ref) {
					// A changed generation is issued only after proven removal or
					// reboot. Old transaction tokens must not reach the new worker.
					closeRouter()
					active = network.Status{}
				}
				n.mu.Lock()
				n.domain = ref
				n.mu.Unlock()
			}
		}
		// A persistent journal may outlive this process; reconcile before attaching.
		if active.Transaction == "" {
			var view struct {
				Transactions []network.Status `json:"transactions"`
			}
			if e := m.meshRuntimeHelper(ctx, n, "status", nil, &view); e != nil {
				err = e
			} else {
				for _, s := range view.Transactions {
					orphan := n == m.native && strings.HasPrefix(s.Owner.Binding, "mesh-") && s.Owner.Node == m.snapshot().NodeID && !m.meshOwnerConfigured(s.Owner)
					if s.Owner == meshOwner(c, m.snapshot().NodeID) || orphan {
						active = s
						break
					}
				}
			}
		}
		if !c.Enabled {
			err = recover()
			n.mu.Lock()
			n.status = "stopped"
			n.error = ""
			if err != nil {
				n.error = err.Error()
			}
			n.mu.Unlock()
		} else {

			var request network.Request
			var until time.Time
			if err == nil {
				request, until, err = m.meshRequest(c)
			}
			if router != nil {
				select {
				case e := <-routerDone:
					err = fmt.Errorf("native packet device stopped: %v", e)
				default:
				}
			}
			if err == nil && active.Transaction != "" && (active.Owner != request.Owner || active.AppliedRevision != request.Revision || active.Error != "") {
				err = recover()
			}
			if err == nil && active.Transaction == "" {
				var p network.Plan
				err = m.meshRuntimeHelper(ctx, n, "plan", request, &p)
				if err == nil {
					err = m.meshRuntimeHelper(ctx, n, "apply", p, &active)
				}
			}
			if err == nil {
				ref := network.TransactionRef{Owner: active.Owner, Transaction: active.Transaction}
				err = m.meshRuntimeHelper(ctx, n, "lease", network.GuardLease{TransactionRef: ref, Until: until}, nil)
				if err == nil && router == nil {
					var dev interface {
						ReadPacket() ([]byte, error)
						WritePacket([]byte) error
						Close() error
					}
					if c.Isolated {
						ns := n.domainRef()
						if ns == nil {
							err = errors.New("隔离网络实例不可用")
						} else {
							setup, cancel := context.WithTimeout(ctx, 10*time.Second)
							dev, err = (netdomain.Client{Socket: m.config.NetworkSocket, Reference: *ns, ViaManager: true}).Attach(ctx, setup, netdomain.AttachRequest{TransactionRef: ref, Interface: c.Interface})
							cancel()
						}
					} else {
						dev, err = tun.Open(c.Interface)
					}
					if err == nil {
						router, err = mesh.NewWithQoS(dev, c.QoS)
						if err == nil {
							router.SetRouteCache(c.RouteCache)
							err = router.SetPreferences(c.RoutePreferences)
							if err == nil {
								err = router.SetSelection(c.PathSelection)
							}
						}
						if err != nil {
							dev.Close()
						} else {
							routerDone = make(chan error, 1)
							go func(r *mesh.Router, done chan error) { done <- r.Run(ctx); close(done) }(router, routerDone)
							n.mu.Lock()
							n.router = router
							n.activeRevision = request.Revision
							n.mu.Unlock()
						}
					}
				}
				if err == nil && active.Phase == "pending" {
					err = m.meshRuntimeHelper(ctx, n, "confirm", ref, &active)
				}
				if err == nil && c.Isolated {
					m.meshDomainDNS(ctx, n, c, active, until)
				}
			}
			if err != nil {
				cleanup := recover()
				if cleanup != nil {
					err = fmt.Errorf("%v; 清理: %w", err, cleanup)
				}
			}
			n.mu.Lock()
			n.error = ""
			n.status = "ready"
			if err != nil {
				n.error = err.Error()
				n.status = "waiting"
			}
			n.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (m *ClientManager) nativeCurrent(p PeerRule) error {
	if p.Transit != nil {
		return m.packetRouteCurrent(p)
	}
	if p.Protocol != "route" || p.Targets == nil || p.Sources == nil || p.ServicePolicy == nil || p.ServicePolicy.Network == nil {
		return errors.New("native authorization required")
	}
	n, err := m.meshRuntimeFor(p)
	if err != nil {
		return err
	}
	c := n.config()
	if !c.Enabled || c.Network != p.Targets.Network || c.Ownership.RoutingDomain != p.Targets.RoutingDomain {
		return errors.New("local Mesh not enabled")
	}
	if err := nativeLocalScope(c, p, m.snapshot().NodeID); err != nil {
		return err
	}
	if p.Provider == m.snapshot().NodeID {
		service, err := m.authorizedPeerService(p)
		if err != nil {
			return err
		}
		if model.Digest(service.Network) != model.Digest(p.ServicePolicy.Network) {
			return errors.New("local network policy changed")
		}
	} else {
		if err := m.checkConsumerGrant(p); err != nil {
			return err
		}
	}
	return nil
}

func nativeLocalScope(c meshConfig, p PeerRule, node string) error {
	configured, e := model.ParseSourceSet(c.Ownership.Prefixes)
	if e != nil {
		return e
	}
	local := p.Sources
	if p.Provider == node {
		local = p.Targets
	}
	if local == nil {
		return errors.New("local address authorization missing")
	}
	wanted, e := model.ParseSourceSet(local.Prefixes)
	if e != nil || !configured.Contains(wanted) {
		return errors.New("session exceeds local Mesh address selection")
	}
	return nil
}
