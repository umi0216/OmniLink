package ingress

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"stunturn/internal/observability"
	"sync"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"stunturn/internal/storage"
)

type Backend struct {
	Target       string `json:"target,omitempty"`
	Peer         string `json:"peer,omitempty"`
	LocalService string `json:"local_service,omitempty"`
	Scheme       string `json:"scheme"`
	TLSName      string `json:"tls_name,omitempty"`
	Weight       int    `json:"weight"`
}
type Rule struct {
	ManagedTLS       bool      `json:"managed_tls,omitempty"`
	CertificateAsset string    `json:"certificate_asset,omitempty"`
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Listen           string    `json:"listen"`
	Domain           string    `json:"domain,omitempty"`
	Path             string    `json:"path"`
	StripPrefix      bool      `json:"strip_prefix"`
	TLS              bool      `json:"tls"`
	Enabled          bool      `json:"enabled"`
	Backends         []Backend `json:"backends"`
}
type ingressRuntime struct {
	cancel    context.CancelFunc
	ctx       context.Context
	signature string
}
type Manager struct {
	mu             sync.Mutex
	file           string
	config         Config
	rules          []Rule
	runtimes       map[string]*ingressRuntime
	servers        map[string]*http.Server
	listeners      map[string]net.Listener
	sequences      map[string]int
	health         map[string]bool
	ctx            context.Context
	lastError      string
	authorizations map[string]string
}

func New(c Config) (*Manager, error) {
	if c.Resolve == nil {
		return nil, errors.New("ingress requires an authorized backend resolver")
	}
	p := &Manager{config: c, file: c.StateFile, rules: []Rule{}, runtimes: map[string]*ingressRuntime{}, servers: map[string]*http.Server{}, listeners: map[string]net.Listener{}, sequences: map[string]int{}, health: map[string]bool{}, authorizations: map[string]string{}}
	b, err := os.ReadFile(p.file)
	if err == nil {
		err = json.Unmarshal(b, &p.rules)
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, r := range p.rules {
		if err := validateIngress(r); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func validateIngress(r Rule) error {
	h, p, e := net.SplitHostPort(r.Listen)
	port, err := strconv.Atoi(p)
	if e != nil || err != nil || net.ParseIP(h) == nil || port < 1024 || port > 65535 || r.Name == "" || len(r.Name) > 100 || len(r.ID) > 64 {
		return errors.New("入口需要名称、明确监听 IP 和 1024–65535 端口")
	}
	if r.Domain != "" && !model.ValidDomain(r.Domain) {
		return errors.New("域名格式无效")
	}
	if r.ManagedTLS && (!r.TLS || r.Domain == "") {
		return errors.New("受管证书需要 HTTPS 和域名")
	}
	if len(r.CertificateAsset) > 64 {
		return errors.New("invalid certificate asset")
	}
	if r.Path == "" || !strings.HasPrefix(r.Path, "/") || len(r.Path) > 512 || strings.ContainsAny(r.Path, "?#\\\r\n") {
		return errors.New("路径前缀必须以 / 开头")
	}
	if len(r.Backends) < 1 || len(r.Backends) > 16 {
		return errors.New("需要 1–16 个后端")
	}
	for _, b := range r.Backends {
		count := 0
		for _, v := range []string{b.Target, b.Peer, b.LocalService} {
			if v != "" {
				count++
			}
		}
		if b.Target != "" {
			h, p, e := net.SplitHostPort(b.Target)
			ip := net.ParseIP(h)
			n, ne := strconv.Atoi(p)
			if e != nil || ne != nil || n < 1 || n > 65535 || ip == nil || ip.IsUnspecified() || (!ip.IsPrivate() && !ip.IsLoopback()) {
				return errors.New("后端需要明确的内网或回环 IP:端口")
			}
		}
		if count != 1 || (b.Scheme != "http" && b.Scheme != "https") || b.Weight < 1 || b.Weight > 100 || len(b.TLSName) > 253 {
			return errors.New("请选择已授权 TCP 互访或本机服务、HTTP(S) 协议和有效权重")
		}
	}
	return nil
}
func (p *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.config.Enabled {
		httpx.Error(w, 403, errors.New("本节点未启用入口托管"))
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Method == "GET" {
		httpx.Reply(w, 200, map[string]any{"rules": p.rules, "health": p.health, "error": p.lastError, "listeners": len(p.listeners)})
		return
	}
	next := append([]Rule{}, p.rules...)
	if r.Method == "POST" || r.Method == "PUT" {
		var rule Rule
		if err := httpx.Decode(w, r, &rule); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if r.Method == "POST" {
			rule.ID = security.RandomID()
		} else {
			rule.ID = r.PathValue("id")
		}
		if err := validateIngress(rule); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		for _, b := range rule.Backends {
			if _, ok := p.config.Resolve(b); !ok {
				httpx.Error(w, 409, errors.New("后端不是本节点的已授权固定 TCP 入口或有效本机服务"))
				return
			}
		}
		found := false
		for i, x := range next {
			if x.ID == rule.ID {
				next[i] = rule
				found = true
			}
		}
		if r.Method == "POST" {
			if len(next) >= 32 {
				httpx.Error(w, 409, errors.New("最多 32 个入口"))
				return
			}
			next = append(next, rule)
		} else if !found {
			httpx.Error(w, 404, errors.New("入口不存在"))
			return
		}
	} else {
		found := false
		for i, x := range next {
			if x.ID == r.PathValue("id") {
				next = append(next[:i], next[i+1:]...)
				found = true
				break
			}
		}
		if !found {
			httpx.Error(w, 404, errors.New("入口不存在"))
			return
		}
	}
	if err := p.applyLocked(next, true); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}

func (p *Manager) applyLocked(next []Rule, persist bool) error {
	modes := map[string]bool{}
	matches := map[string]bool{}
	tlsSelections := map[string]string{}
	for _, r := range next {
		if !r.Enabled {
			continue
		}
		if mode, ok := modes[r.Listen]; ok && mode != r.TLS {
			return errors.New("同一监听地址不能混用 HTTP 和 HTTPS")
		}
		if r.TLS {
			key := r.Listen + "|" + r.Domain
			selection := "legacy"
			if r.ManagedTLS {
				selection = "managed:" + r.CertificateAsset
			}
			if old, ok := tlsSelections[key]; ok && old != selection {
				return errors.New("同一域名监听的证书选择必须一致")
			}
			tlsSelections[key] = selection
		}
		modes[r.Listen] = r.TLS
		key := r.Listen + "|" + r.Domain + "|" + r.Path
		if matches[key] {
			return errors.New("域名和路径入口重复")
		}
		matches[key] = true
	}
	for addr := range p.servers {
		for _, r := range p.rules {
			if r.Enabled && r.Listen == addr {
				if mode, ok := modes[addr]; ok && mode != r.TLS {
					return errors.New("请先停用此端口，再切换 HTTP / HTTPS")
				}
				break
			}
		}
	}
	staged := map[string]net.Listener{}
	fail := func() {
		for _, l := range staged {
			l.Close()
		}
	}
	if p.ctx != nil {
		for addr, secure := range modes {
			if p.servers[addr] != nil {
				continue
			}
			l, err := net.Listen("tcp", addr)
			if err != nil {
				fail()
				return errors.New("入口端口占用或无法监听")
			}
			if secure {
				cert, err := tls.LoadX509KeyPair(p.config.Certificate, p.config.PrivateKey)
				if err != nil {
					l.Close()
					fail()
					return errors.New("节点 TLS 证书不可用")
				}
				address := addr
				l = tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
					p.mu.Lock()
					var rule *Rule
					for _, r := range p.rules {
						if r.Enabled && r.Listen == address && r.Domain == strings.ToLower(h.ServerName) && r.ManagedTLS {
							copy := r
							rule = &copy
							break
						}
					}
					p.mu.Unlock()
					if rule != nil {
						if p.config.CertificateFor == nil {
							return nil, errors.New("certificate manager unavailable")
						}
						return p.config.CertificateFor(rule.Domain, rule.CertificateAsset)
					}
					return &cert, nil
				}})
			}
			staged[addr] = l
		}
	}
	if persist {
		if err := storage.WriteJSON(p.file, next); err != nil {
			fail()
			return err
		}
	}
	desired := map[string]bool{}
	for _, r := range next {
		if !r.Enabled {
			continue
		}
		desired[r.ID] = true
		encoded, _ := json.Marshal(r)
		prior := p.runtimes[r.ID]
		if prior != nil && prior.signature == string(encoded) {
			continue
		}
		if prior != nil {
			prior.cancel()
		}
		for key := range p.health {
			if strings.HasPrefix(key, r.ID+"/") {
				delete(p.health, key)
			}
		}
		base := p.ctx
		if base == nil {
			base = context.Background()
		}
		ctx, cancel := context.WithCancel(base)
		p.runtimes[r.ID] = &ingressRuntime{ctx: ctx, cancel: cancel, signature: string(encoded)}
	}
	for id, rt := range p.runtimes {
		if !desired[id] {
			rt.cancel()
			delete(p.runtimes, id)
		}
	}
	p.lastError = ""
	p.rules = next
	for addr, srv := range p.servers {
		if _, ok := modes[addr]; !ok {
			srv.Close()
			p.listeners[addr].Close()
			delete(p.servers, addr)
			delete(p.listeners, addr)
		}
	}
	for addr, l := range staged {
		address := addr
		srv := httpx.Server(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.proxy(address, w, r) }))
		p.servers[addr] = srv
		p.listeners[addr] = l
		go srv.Serve(l)
	}
	return nil
}
func (p *Manager) Run(ctx context.Context) error {
	if !p.config.Enabled {
		<-ctx.Done()
		return nil
	}
	p.mu.Lock()
	p.ctx = ctx
	if err := p.applyLocked(p.rules, false); err != nil {
		p.lastError = err.Error()
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, rt := range p.runtimes {
			rt.cancel()
		}
		for _, s := range p.servers {
			s.Close()
		}
		for _, l := range p.listeners {
			l.Close()
		}
	}()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			p.mu.Lock()
			if p.lastError != "" {
				if err := p.applyLocked(p.rules, false); err != nil {
					p.lastError = err.Error()
				}
			}
			p.mu.Unlock()
			p.probe(ctx)
		}
	}
}
func ingressMatch(path, prefix string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/")
}
func (p *Manager) proxy(addr string, w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p.mu.Lock()
	var selected *Rule
	for _, entry := range p.rules {
		entry := entry
		if entry.Enabled && entry.Listen == addr && (entry.Domain == "" || entry.Domain == host) && ingressMatch(r.URL.Path, entry.Path) {
			if selected == nil || len(entry.Path) > len(selected.Path) || (len(entry.Path) == len(selected.Path) && entry.Domain != "") {
				selected = &entry
			}
		}
	}
	if selected == nil {
		p.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	w, finish := observability.Access(w, r, selected.ID, "")
	defer finish()
	rt := p.runtimes[selected.ID]
	if rt == nil {
		p.mu.Unlock()
		http.Error(w, "Ingress is starting", 503)
		return
	}
	choices := []Backend{}
	for i, b := range selected.Backends {
		if healthy, known := p.health[fmt.Sprintf("%s/%d", selected.ID, i)]; known && !healthy {
			continue
		}
		for n := 0; n < b.Weight; n++ {
			choices = append(choices, b)
		}
	}
	if len(choices) == 0 {
		p.mu.Unlock()
		http.Error(w, "No healthy authorized backend", 503)
		return
	}
	b := choices[p.sequences[selected.ID]%len(choices)]
	p.sequences[selected.ID]++
	p.mu.Unlock()
	if selected.ManagedTLS {
		if p.config.CertificateFor == nil {
			http.Error(w, "Certificate unavailable", 503)
			return
		}
		if _, e := p.config.CertificateFor(selected.Domain, selected.CertificateAsset); e != nil {
			http.Error(w, "Certificate authorization unavailable", 503)
			return
		}
	}
	target, ok := p.config.Resolve(b)
	if !ok {
		http.Error(w, "Backend authorization unavailable", 503)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(rt.ctx, cancel)
	defer stop()
	r = r.WithContext(ctx)
	tr := httpx.Transport()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: b.TLSName}
	defer tr.CloseIdleConnections()
	u := &url.URL{Scheme: b.Scheme, Host: target}
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = tr
	director := proxy.Director
	proxy.Director = func(out *http.Request) {
		director(out)
		out.Header.Del("Forwarded")
		out.Header.Del("X-Forwarded-For")
		out.Header.Del("X-Forwarded-Host")
		out.Header.Del("X-Forwarded-Proto")
		out.Header.Set("X-Forwarded-Host", r.Host)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		out.Header.Set("X-Forwarded-Proto", scheme)
		out.Host = target
		if b.TLSName != "" {
			out.Host = b.TLSName
		}
		if selected.StripPrefix && selected.Path != "/" {
			out.URL.Path = strings.TrimPrefix(out.URL.Path, strings.TrimSuffix(selected.Path, "/"))
			if out.URL.Path == "" {
				out.URL.Path = "/"
			}
			out.URL.RawPath = ""
		}
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { http.Error(w, "Backend unavailable", 502) }
	proxy.ServeHTTP(w, r)
}
func (p *Manager) probe(ctx context.Context) {
	p.mu.Lock()
	rules := append([]Rule{}, p.rules...)
	p.mu.Unlock()
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		for i, b := range r.Backends {
			target, ok := p.config.Resolve(b)
			healthy := false
			if ok {
				check, cancel := context.WithTimeout(ctx, 2*time.Second)
				tr := httpx.Transport()
				tr.Proxy = nil
				tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: b.TLSName}
				req, _ := http.NewRequestWithContext(check, "GET", b.Scheme+"://"+target+"/", nil)
				resp, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
				healthy = err == nil
				if resp != nil {
					healthy = resp.StatusCode < 500
					resp.Body.Close()
				}
				tr.CloseIdleConnections()
				cancel()
			}
			p.mu.Lock()
			current := p.runtimes[r.ID]
			encoded, _ := json.Marshal(r)
			if current != nil && current.signature == string(encoded) {
				p.health[fmt.Sprintf("%s/%d", r.ID, i)] = healthy

			}
			p.mu.Unlock()
		}
	}
}

// Authorization changes close active requests independently of slow health probes.
func (p *Manager) ReconcileAuthorizations() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.rules {
		signature := ""
		for _, b := range r.Backends {
			target, ok := p.config.Resolve(b)
			signature += fmt.Sprintf("%t:%s|", ok, target)
		}
		if p.authorizations[r.ID] == signature {
			continue
		}
		p.authorizations[r.ID] = signature
		if rt := p.runtimes[r.ID]; rt != nil {
			rt.cancel()
			base := p.ctx
			if base == nil {
				base = context.Background()
			}
			ctx, cancel := context.WithCancel(base)
			p.runtimes[r.ID] = &ingressRuntime{ctx: ctx, cancel: cancel, signature: rt.signature}
		}
	}
}

// Config resolves only already-authorized fixed backends, never arbitrary targets.
type Config struct {
	CertificateFor func(domain, asset string) (*tls.Certificate, error)
	StateFile      string
	Certificate    string
	PrivateKey     string
	Enabled        bool
	Resolve        func(Backend) (string, bool)
}
