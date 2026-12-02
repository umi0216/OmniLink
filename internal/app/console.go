package app

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"stunturn/internal/observability"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"stunturn/internal/webui"
)

func (g *Gateway) ConsoleHandler() http.Handler {
	mux := http.NewServeMux()
	if g.cluster != nil {
		mux.Handle("GET /cluster/transport", g.cluster)
	}
	web := webui.Files()
	mux.Handle("GET /", http.FileServer(http.FS(web)))
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) || !g.auth.allowLogin(r) {
			httpx.Reply(w, 429, map[string]string{"error": "登录尝试过于频繁，请稍后重试"})
			return
		}
		var input struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := httpx.Decode(w, r, &input); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		s, valid := g.auth.login(w, input.Username, input.Password)
		if !valid {
			httpx.Reply(w, 401, map[string]string{"error": "用户名或密码不正确"})
			return
		}
		httpx.Reply(w, 200, map[string]string{"csrf_token": s.CSRF, "username": g.auth.user()})
	})
	protected := func(handler func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			s, ok := g.auth.get(r)
			if !ok {
				httpx.Reply(w, 401, map[string]string{"error": "请先登录"})
				return
			}
			if r.Method != "GET" && r.Method != "HEAD" && !mutationOK(r, s) {
				httpx.Reply(w, 403, map[string]string{"error": "请求验证失败，请刷新页面后重试"})
				return
			}
			if g.plane != nil && g.plane.active && strings.HasPrefix(r.URL.Path, "/api/managed/") {
				if err := g.plane.prepare(); err != nil {
					httpx.Error(w, 503, err)
					return
				}
			}
			handler(w, r)
		}
	}
	mux.HandleFunc("GET /api/session", protected(func(w http.ResponseWriter, r *http.Request) {
		s, _ := g.auth.get(r)
		httpx.Reply(w, 200, map[string]string{"csrf_token": s.CSRF, "username": g.auth.user()})
	}))
	mux.HandleFunc("POST /api/logout", protected(func(w http.ResponseWriter, r *http.Request) {
		g.auth.logout(w, r)
		httpx.Reply(w, 200, map[string]bool{"ok": true})
	}))
	for _, method := range []string{"GET", "POST", "PUT"} {
		mux.HandleFunc(method+" /api/operations/{id}/{action}", g.operations)
	}
	for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
		mux.HandleFunc(method+" /api/managed/{node}/{action}", protected(g.managedNode))
		mux.HandleFunc(method+" /api/managed/{node}/{action}/{item}", protected(g.managedNode))
	}
	mux.HandleFunc("POST /api/cluster/transfer", protected(func(w http.ResponseWriter, r *http.Request) {
		if g.cluster == nil {
			httpx.Error(w, 409, errors.New("未启用集群"))
			return
		}
		var input struct {
			ID string `json:"id"`
		}
		if err := httpx.Decode(w, r, &input); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		transfer := g.cluster.Transfer
		if g.plane != nil && g.plane.active {
			transfer = func(id string) error { return g.plane.transfer(r.Context(), id) }
		}
		if err := transfer(input.ID); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET /api/cluster", protected(func(w http.ResponseWriter, r *http.Request) {
		status := map[string]any{"enabled": false}
		if g.cluster != nil {
			status = namedClusterStatus(g.cluster.Status(), g.local, g.store)
		}
		if g.plane != nil {
			status["active_active"] = g.plane.active
			status["authority"] = map[string]any{"mode": g.plane.config.Mode, "revision": g.store.snapshot().Revision, "cached": g.plane.cached(), "valid_until": g.plane.until()}
			status["roles"] = g.roles
		}
		httpx.Reply(w, 200, status)
	}))
	for _, method := range []string{"GET", "POST"} {
		mux.HandleFunc(method+" /api/cluster/members", protected(func(w http.ResponseWriter, r *http.Request) {
			if g.plane == nil {
				httpx.Error(w, 409, errors.New("schema v2 required"))
				return
			}
			g.plane.membershipHTTP(w, r)
		}))
	}
	mux.HandleFunc("POST /api/resources/migrations", protected(g.stageResourceMigration))
	mux.HandleFunc("POST /api/resources/migrations/{id}/cancel", protected(g.cancelResourceMigration))
	mux.HandleFunc("POST /node-api/resources/migrations/{id}/complete", g.completeResourceMigration)
	mux.HandleFunc("POST /api/resources/certificates/activate", protected(g.activateCertificates))
	mux.HandleFunc("GET /api/resources/certificates", protected(g.certificateGrants))
	mux.HandleFunc("POST /api/resources/certificates/grants", protected(g.certificateGrants))
	mux.HandleFunc("DELETE /api/resources/certificates/{kind}/{id}", protected(g.certificateGrants))
	mux.HandleFunc("POST /node-api/certificates/publish", g.publishCertificate)
	mux.HandleFunc("POST /node-api/certificates/transfer/{owner}", g.relayCertificate)
	mux.HandleFunc("GET /api/resources/status", protected(g.resourceStatus))
	mux.HandleFunc("GET /api/resources", protected(g.resourcesHTTP))
	mux.HandleFunc("POST /api/resources/activate", protected(g.activateResources))
	mux.HandleFunc("POST /api/resources/addresses/activate", protected(g.activateAddresses))
	mux.HandleFunc("POST /api/resources/dual-stack/activate", protected(g.activateDualStack))
	mux.HandleFunc("POST /api/resources/mesh-grants", protected(g.meshGrants))
	mux.HandleFunc("POST /api/resources/native-network/activate", protected(g.activateNativeNetwork))
	mux.HandleFunc("POST /api/resources/frames/activate", protected(g.activateFrames))
	mux.HandleFunc("POST /api/resources/frames/domains", protected(g.createBridgeDomain))
	mux.HandleFunc("POST /api/resources/frames/macs", protected(g.allocateMAC))
	mux.HandleFunc("DELETE /api/resources/frames/{kind}/{id}", protected(g.revokeFrameResource))
	mux.HandleFunc("POST /api/resources/ipam/activate", protected(g.activateIPAM))
	mux.HandleFunc("POST /api/resources/pools", protected(g.createPool))
	mux.HandleFunc("DELETE /api/resources/pools/{id}", protected(g.disablePool))
	mux.HandleFunc("POST /api/resources/addresses/automatic", protected(g.automaticAddress))
	mux.HandleFunc("POST /api/resources/addresses/lifecycle/activate", protected(g.activateAddressLifecycle))
	mux.HandleFunc("POST /api/resources/addresses/release/activate", protected(g.activateAddressRelease))
	mux.HandleFunc("POST /api/resources/packet-routes/activate", protected(g.activatePacketRoutes))
	mux.HandleFunc("POST /api/resources/addresses/{id}/release", protected(g.releaseAddress))
	mux.HandleFunc("POST /api/resources/addresses/{id}/release/{operation}", protected(g.releaseAddress))
	mux.HandleFunc("GET /api/resources/addresses/{id}/release", protected(g.addressReleaseStatus))
	mux.HandleFunc("POST /api/resources/addresses/{id}/renew", protected(g.renewAddress))
	mux.HandleFunc("POST /api/resources/addresses", protected(g.allocateAddress))
	mux.HandleFunc("DELETE /api/resources/addresses/{id}", protected(g.revokeAddress))
	mux.HandleFunc("POST /api/resources/grants", protected(g.grantResources))
	mux.HandleFunc("DELETE /api/resources/grants/{id}", protected(g.revokeResourceGrant))
	mux.HandleFunc("POST /api/resources/services/revoke", protected(g.revokePublishedService))
	mux.HandleFunc("POST /node-api/resources/services", g.publishService)
	mux.HandleFunc("POST /node-api/resources/private-access", g.privateAccess)
	mux.HandleFunc("GET /node-api/private-members", g.privateMembers)
	mux.HandleFunc("POST /api/resources/private-http/activate", protected(g.activatePrivateHTTP))
	mux.HandleFunc("POST /api/resources/datagrams/activate", protected(g.activateDatagrams))
	mux.HandleFunc("GET /api/peers", protected(g.peerState))
	mux.HandleFunc("GET /api/authority/requests/{id}", protected(func(w http.ResponseWriter, r *http.Request) {
		if g.plane != nil && g.plane.active {
			if err := g.plane.prepare(); err != nil {
				httpx.Error(w, 503, err)
				return
			}
		}
		d := g.store.authority.Snapshot()
		for _, receipt := range d.Requests {
			if receipt.ID == r.PathValue("id") {
				httpx.Reply(w, 200, map[string]any{"request_id": receipt.ID, "committed": true, "revision": receipt.Revision})
				return
			}
		}
		httpx.Reply(w, 404, map[string]any{"request_id": r.PathValue("id"), "result": "unknown_or_outside_retention", "current_revision": d.Revision})
	}))
	for _, method := range []string{"GET", "PUT"} {
		mux.HandleFunc(method+" /api/cluster/roles", protected(g.roleDirectory))
	}
	mux.HandleFunc("POST /api/peers/plan", protected(g.planPeerAccess))
	mux.HandleFunc("POST /api/peers", protected(g.savePeerRule))
	mux.HandleFunc("PUT /api/peers/{id}", protected(g.savePeerRule))
	mux.HandleFunc("DELETE /api/peers/{id}", protected(g.deletePeerRule))
	mux.HandleFunc("POST /node-api/peer-config", g.peerConfig)
	mux.HandleFunc("GET /node-api/peer/{id}", g.connectPeer)
	mux.HandleFunc("GET /api/account", protected(g.auth.accountAPI))
	mux.HandleFunc("PUT /api/account", protected(g.auth.accountAPI))
	for _, method := range []string{"GET", "PUT"} {
		mux.HandleFunc(method+" /api/profile", protected(func(w http.ResponseWriter, r *http.Request) {
			if g.local == nil {
				httpx.Error(w, 409, errors.New("请先启用统一节点"))
				return
			}
			g.local.profileAPI(w, r)
		}))
	}
	mux.HandleFunc("PUT /node-api/profile", g.renameEnrolledNode)
	mux.HandleFunc("GET /api/state", protected(g.consoleState))
	mux.HandleFunc("GET /api/metrics", protected(g.performance))
	mux.HandleFunc("GET /api/system", protected(g.systemStatus))
	mux.HandleFunc("GET /api/server-firewall", protected(g.serverFirewallAPI))
	mux.HandleFunc("POST /api/server-firewall/{operation}", protected(g.serverFirewallAPI))
	mux.HandleFunc("GET /api/logs", protected(observability.Handler))
	mux.HandleFunc("GET /api/system/network", protected(g.networkAPI))
	mux.HandleFunc("POST /api/system/network/{operation}", protected(g.networkAPI))
	for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
		mux.HandleFunc(method+" /api/local/{action}", protected(g.localNodeAPI))
		mux.HandleFunc(method+" /api/local/{action}/{id}", protected(g.localNodeAPI))
	}
	mux.HandleFunc("POST /api/nodes/join-codes", protected(g.createJoinCode))
	mux.HandleFunc("DELETE /api/nodes/{id}", protected(g.removeNode))
	mux.HandleFunc("PUT /api/nodes/{id}/path", protected(g.setNodePath))
	mux.HandleFunc("POST /node-api/enroll", g.enrollNode)
	mux.HandleFunc("GET /node-api/connect", g.connectNode)
	mux.HandleFunc("GET /node-api/path", g.connectNodePath)
	mux.HandleFunc("POST /node-api/heartbeat", g.nodeHeartbeat)
	mux.HandleFunc("POST /api/proxies", protected(g.saveRule))
	mux.HandleFunc("PUT /api/proxies/{id}", protected(g.saveRule))
	mux.HandleFunc("DELETE /api/proxies/{id}", protected(g.deleteRule))
	mux.HandleFunc("POST /api/proxies/{id}/toggle", protected(g.toggleRule))
	mux.HandleFunc("POST /api/certificates", protected(g.requestCertificate))
	mux.HandleFunc("POST /api/certificates/dns/{job}/{action}", protected(g.dnsAction))
	mux.HandleFunc("POST /api/dns/providers", protected(g.configureDNS))
	mux.HandleFunc("GET /api/dns/drivers", protected(g.dnsDrivers))
	mux.HandleFunc("GET /api/domains/check", protected(func(w http.ResponseWriter, r *http.Request) {
		domain := normalizedDomain(r.URL.Query().Get("domain"))
		if !model.ValidDomain(domain) {
			httpx.Error(w, 400, errors.New("域名格式无效"))
			return
		}
		httpx.Reply(w, 200, g.checkDNS(r.Context(), domain))
	}))
	return g.clusterGate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.roleAllowed("gateway") && stringsHasPrefix(r.URL.Path, "/api/proxies") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; style-src-elem 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}))
}
func (g *Gateway) consoleState(w http.ResponseWriter, r *http.Request) {
	d := g.store.snapshot()
	d.Certificates = g.certificateViews(d.Certificates)
	nodes := g.nodes()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	g.mu.RLock()
	probes := map[string]Probe{}
	for k, p := range g.probes {
		probes[k] = p
	}
	requests := g.requests
	g.mu.RUnlock()
	ipPorts := []int{}
	if g.config.IPListen != "" {
		ipPorts = ipEntryPorts()
	}
	tlsError := ""
	if g.local != nil && g.local.certs != nil {
		tlsError = g.local.certificateSyncError()
	}
	httpx.Reply(w, 200, map[string]any{"tls_error": tlsError, "local_node": g.localNodeView(), "nodes": nodes, "rules": d.Rules, "certificates": d.Certificates, "dns_providers": d.DNSProviders, "events": d.Events, "probes": probes, "requests": requests, "public_ip": g.config.PublicIP, "ip_entry_ports": ipPorts})
}
func (g *Gateway) saveRule(w http.ResponseWriter, r *http.Request) {
	var rule ProxyRule
	if err := httpx.Decode(w, r, &rule); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	id := r.PathValue("id")
	if r.Method == "POST" {
		rule.ID = security.RandomID()
	} else {
		if id == "" {
			http.NotFound(w, r)
			return
		}
		rule.ID = id
	}
	if err := validateRule(&rule, g.nodePolicies()); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if (rule.IPPort != 0 || rule.IPDefault) && g.config.IPListen == "" {
		httpx.Error(w, 400, errors.New("当前公网节点尚未配置 IP 入口"))
		return
	}
	err := g.store.update(func(d *DiskState) error {
		if len(d.Rules) >= 256 && r.Method == "POST" {
			return errors.New("最多支持 256 条代理规则")
		}
		for _, other := range d.Rules {
			if other.ID != rule.ID {
				if rule.IPDefault && other.IPDefault {
					return errors.New("IP 标准 HTTPS 443 入口已被其他规则使用")
				}
				if rule.IPPort != 0 && other.IPPort == rule.IPPort {
					return errors.New("IP 入口端口已被其他规则使用")
				}
				for _, domain := range rule.Domains {
					for _, taken := range other.Domains {
						if taken == domain {
							return errors.New("域名已被其他规则使用：" + domain)
						}
					}
				}
			}
		}
		if rule.HTTPSRedirect {
			for _, domain := range rule.Domains {
				found := false
				for _, c := range d.Certificates {
					if certificateCovers(c.Domain, domain) && c.Installed {
						found = true
					}
				}
				if !found {
					return errors.New("请先为所有域名申请证书，再开启 HTTPS 跳转")
				}
			}
		}
		if r.Method == "POST" {
			d.Rules = append(d.Rules, rule)
		} else {
			found := false
			for i, v := range d.Rules {
				if v.ID == rule.ID {
					d.Rules[i] = rule
					found = true
				}
			}
			if !found {
				return errors.New("代理规则不存在")
			}
		}
		audit(d, "proxy.save", rule.Name)
		return nil
	})
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	g.wakeProbes()
	httpx.Reply(w, 200, rule)
}
func (g *Gateway) deleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := g.store.update(func(d *DiskState) error {
		for i, v := range d.Rules {
			if v.ID == id {
				d.Rules = append(d.Rules[:i], d.Rules[i+1:]...)
				audit(d, "proxy.delete", v.Name)
				return nil
			}
		}
		return errors.New("规则不存在")
	})
	if err != nil {
		httpx.Error(w, 404, err)
		return
	}
	g.wakeProbes()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
func (g *Gateway) toggleRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := g.store.update(func(d *DiskState) error {
		for i, v := range d.Rules {
			if v.ID == id {
				d.Rules[i].Enabled = !v.Enabled
				audit(d, "proxy.toggle", v.Name)
				return nil
			}
		}
		return errors.New("规则不存在")
	})
	if err != nil {
		httpx.Error(w, 404, err)
		return
	}
	g.wakeProbes()
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

func normalizedDomain(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
