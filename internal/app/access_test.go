package app

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
)

const testToken = "test-node-token-012345678901234567890123456789"

func testConfig(t *testing.T) GatewayConfig {
	t.Helper()
	salt := "test-salt-0123456789"
	hash, _ := pbkdf2.Key(sha256.New, "test-password", []byte(salt), 210000, 32)
	return GatewayConfig{PublicListen: "127.0.0.1:8080", ConsoleListen: "127.0.0.1:9090", ControlListen: "127.0.0.1:9080", LeaseSeconds: 30, AdminToken: strings.Repeat("a", 40), StatePath: filepath.Join(t.TempDir(), "state.json"), PasswordSalt: salt, PasswordHash: hex.EncodeToString(hash), PublicIP: "203.0.113.1", Nodes: map[string]NodePolicy{"office": {Token: testToken, AgentURL: "http://127.0.0.1:9081"}}}
}
func newTestGateway(t *testing.T) *Gateway {
	t.Helper()
	g, err := NewGateway(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	return g
}
func call(h http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
func login(t *testing.T, g *Gateway) (string, string) {
	t.Helper()
	rec := call(g.ConsoleHandler(), "POST", "https://console.test/api/login", map[string]string{"username": "admin", "password": "test-password"}, nil)
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	var data map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &data)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe session cookie")
	}
	return cookies[0].Name + "=" + cookies[0].Value, data["csrf_token"]
}
func TestConsoleAuthenticationAndCSRF(t *testing.T) {
	g := newTestGateway(t)
	h := g.ConsoleHandler()
	if rec := call(h, "GET", "/api/state", nil, nil); rec.Code != 401 {
		t.Fatal("state exposed anonymously")
	}
	if rec := call(h, "POST", "/api/login", map[string]string{"username": "admin", "password": "wrong"}, nil); rec.Code != 401 {
		t.Fatal("bad password accepted")
	}
	cookie, csrf := login(t, g)
	rec := call(h, "GET", "/api/state", nil, map[string]string{"Cookie": cookie})
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	for _, secret := range []string{testToken, g.config.PasswordHash, g.config.AdminToken} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatal("API leaked secret")
		}
	}
	if rec := call(h, "DELETE", "/api/proxies/missing", nil, map[string]string{"Cookie": cookie}); rec.Code != 403 {
		t.Fatal("missing CSRF token accepted")
	}
	if rec := call(h, "DELETE", "https://console.test/api/proxies/missing", nil, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": "https://evil.test"}); rec.Code != 403 {
		t.Fatal("cross-origin write accepted")
	}
	rec = call(h, "POST", "/api/logout", map[string]bool{}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if rec := call(h, "GET", "/api/state", nil, map[string]string{"Cookie": cookie}); rec.Code != 401 {
		t.Fatal("logout retained session")
	}
}
func TestNodeRegistrationAndLeaseExpiry(t *testing.T) {
	g := newTestGateway(t)
	now := time.Now()
	g.now = func() time.Time { return now }
	if rec := call(g.ControlHandler(), "POST", "/v1/register", Registration{NodeID: "office"}, nil); rec.Code != 401 {
		t.Fatal("unauthorized registration accepted")
	}
	rec := call(g.ControlHandler(), "POST", "/v1/register", Registration{NodeID: "office", Name: "Office"}, map[string]string{"Authorization": "Bearer " + testToken})
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if !g.nodes()[0].Online {
		t.Fatal("node not online")
	}
	now = now.Add(31 * time.Second)
	if g.nodes()[0].Online {
		t.Fatal("expired lease remained online")
	}
	if rec := call(g.PublicHandler(), "GET", "http://unconfigured.test/", nil, nil); rec.Code != 404 {
		t.Fatal("empty installation published a service")
	}
}
func TestStandaloneGatewayWithoutNodes(t *testing.T) {
	config := testConfig(t)
	config.Nodes = map[string]NodePolicy{}
	g, err := NewGateway(config)
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, g)
	rec := call(g.ConsoleHandler(), "GET", "/api/state", nil, map[string]string{"Cookie": cookie})
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	var state struct {
		Nodes []NodeView `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil || state.Nodes == nil || len(state.Nodes) != 0 {
		t.Fatal("standalone console must return an empty nodes array", err)
	}
	if rec := call(g.ControlHandler(), "POST", "/v1/register", Registration{NodeID: "unknown"}, map[string]string{"Authorization": "Bearer " + testToken}); rec.Code != 401 {
		t.Fatal("standalone gateway accepted an unconfigured node")
	}
}
func TestProxyCRUDAndPersistence(t *testing.T) {
	g := newTestGateway(t)
	cookie, csrf := login(t, g)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	rule := ProxyRule{Name: "App", Domains: []string{"app.example.com"}, Algorithm: "round_robin", HealthPath: "/healthz", Enabled: true, Backends: []Backend{{NodeID: "office", Target: "http://127.0.0.1:8000", Weight: 1}}}
	rec := call(g.ConsoleHandler(), "POST", "/api/proxies", rule, headers)
	if rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	var saved ProxyRule
	_ = json.Unmarshal(rec.Body.Bytes(), &saved)
	if rec := call(g.ConsoleHandler(), "POST", "/api/proxies", rule, headers); rec.Code != 400 {
		t.Fatal("duplicate domain accepted")
	}
	reopened, err := NewGateway(g.config)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.store.snapshot().Rules) != 1 {
		t.Fatal("configuration lost on restart")
	}
	if rec := call(g.ConsoleHandler(), "POST", "/api/proxies/"+saved.ID+"/toggle", map[string]bool{}, headers); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if g.store.snapshot().Rules[0].Enabled {
		t.Fatal("toggle failed")
	}
	if rec := call(g.ConsoleHandler(), "DELETE", "/api/proxies/"+saved.ID, nil, headers); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if len(g.store.snapshot().Rules) != 0 {
		t.Fatal("delete failed")
	}
}
func TestTargetAndDomainValidation(t *testing.T) {
	for _, raw := range []string{"http://8.8.8.8:80", "http://example.com/", "file:///etc/passwd", "http://user:pass@127.0.0.1:80", "http://127.0.0.1:70000", "http://127.0.0.1:80/?x=1"} {
		if _, err := backendTarget(raw); err == nil {
			t.Errorf("unsafe target accepted: %s", raw)
		}
	}
	for _, domain := range []string{"*.example.com", "example.com;return 200", "-app.example.com", "127.0.0.1", "example.com\n"} {
		if model.ValidDomain(domain) {
			t.Errorf("invalid domain accepted: %q", domain)
		}
	}
	c := testConfig(t)
	c.ConsoleListen = "0.0.0.0:9090"
	if c.Validate() == nil {
		t.Fatal("wildcard console bind accepted")
	}
}
func TestWeightedBalancingAndFailover(t *testing.T) {
	g := newTestGateway(t)
	now := time.Now()
	g.now = func() time.Time { return now }
	g.leases["office"] = Lease{Expires: now.Add(time.Minute)}
	rule := ProxyRule{ID: "test", Algorithm: "round_robin", HealthPath: "/", Backends: []Backend{{NodeID: "office", Target: "http://127.0.0.1:8001", Weight: 1}, {NodeID: "office", Target: "http://127.0.0.1:8002", Weight: 3}}}
	for _, b := range rule.Backends {
		g.probes[backendKey(b, rule)] = Probe{Healthy: true, CheckedAt: now}
	}
	counts := map[string]int{}
	for i := 0; i < 40; i++ {
		b, ok := g.choose(rule)
		if !ok {
			t.Fatal("no backend")
		}
		counts[b.Target]++
		g.active[backendKey(b, rule)]--
	}
	if counts[rule.Backends[0].Target] != 10 || counts[rule.Backends[1].Target] != 30 {
		t.Fatal(counts)
	}
	g.probes[backendKey(rule.Backends[1], rule)] = Probe{Healthy: false, CheckedAt: now}
	for i := 0; i < 10; i++ {
		b, _ := g.choose(rule)
		if b.Target != rule.Backends[0].Target {
			t.Fatal("unhealthy backend selected")
		}
		g.active[backendKey(b, rule)]--
	}
	rule.Algorithm = "least_conn"
	g.probes[backendKey(rule.Backends[1], rule)] = Probe{Healthy: true, CheckedAt: now}
	g.active[backendKey(rule.Backends[0], rule)] = 10
	b, _ := g.choose(rule)
	if b.Target != rule.Backends[1].Target {
		t.Fatal("least connections ignored")
	}
	now = now.Add(21 * time.Second)
	if _, ok := g.choose(rule); ok {
		t.Fatal("stale health check remained routable")
	}
}
func TestEndToEndForwardingAndHealthChecks(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(tunnelTokenHeader) != "" || r.Header.Get(targetHeader) != "" || r.Header.Get(ipPortHeader) != "" {
			t.Error("infrastructure credentials reached business service")
		}
		if r.URL.Path == "/healthz" {
			w.WriteHeader(204)
			return
		}
		httpx.Reply(w, 200, map[string]string{"path": r.URL.EscapedPath(), "query": r.URL.RawQuery, "host": r.Host, "auth": r.Header.Get("Authorization")})
	}))
	defer backend.Close()
	agent, err := NewAgent(AgentConfig{NodeID: "office", Listen: "127.0.0.1:9081", Token: testToken, HeartbeatSeconds: 10, Gateways: []GatewayEndpoint{{URL: "http://127.0.0.1:9080"}}})
	if err != nil {
		t.Fatal(err)
	}
	agentHTTP := httptest.NewServer(agent.Handler())
	defer agentHTTP.Close()
	if resp, err := http.Get(agentHTTP.URL + "/forward/"); err != nil {
		t.Fatal(err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatal("agent accessible without token")
		}
	}
	config := testConfig(t)
	config.Nodes["office"] = NodePolicy{Token: testToken, AgentURL: agentHTTP.URL}
	g, err := NewGateway(config)
	if err != nil {
		t.Fatal(err)
	}
	rule := ProxyRule{ID: "app", Name: "App", Domains: []string{"app.example.com"}, Algorithm: "round_robin", HealthPath: "/healthz", PreserveHost: true, Enabled: true, Backends: []Backend{{NodeID: "office", Target: backend.URL, Weight: 1}}}
	rule.IPPort = 9443
	rule.IPDefault = true
	if err := g.store.update(func(d *DiskState) error { d.Rules = append(d.Rules, rule); return nil }); err != nil {
		t.Fatal(err)
	}
	call(g.ControlHandler(), "POST", "/v1/register", Registration{NodeID: "office"}, map[string]string{"Authorization": "Bearer " + testToken})
	g.checkBackends(context.Background())
	rec := call(g.PublicHandler(), "GET", "http://app.example.com/a%2Fb?q=yes", nil, map[string]string{"Authorization": "Bearer business-token", targetHeader: "http://8.8.8.8", tunnelTokenHeader: "attacker"})
	if rec.Code != 200 {
		t.Fatalf("forward failed: %d %s", rec.Code, rec.Body)
	}
	var got map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got["path"] != "/a%2Fb" || got["query"] != "q=yes" || got["host"] != "app.example.com" || got["auth"] != "Bearer business-token" {
		t.Fatal(got)
	}
	rec = call(g.IPHandler(), "GET", "https://203.0.113.1:9443/a%2Fb?q=ip", nil, map[string]string{ipPortHeader: "9443"})
	if rec.Code != 200 {
		t.Fatalf("IP entry: %d %s", rec.Code, rec.Body)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got["path"] != "/a%2Fb" || got["query"] != "q=ip" || got["host"] != "203.0.113.1:9443" {
		t.Fatal(got)
	}
	if rec := call(g.IPHandler(), "GET", "https://203.0.113.1/", nil, map[string]string{ipPortHeader: "443"}); rec.Code != 200 {
		t.Fatalf("default IP entry: %d %s", rec.Code, rec.Body)
	}
	if rec := call(g.PublicHandler(), "GET", "https://203.0.113.1:9443/", nil, map[string]string{ipPortHeader: "9443"}); rec.Code != 404 {
		t.Fatal("IP route could be selected through domain ingress")
	}
	for path, port := range map[string]string{"https://203.0.113.1:9444/": "9444", "https://app.example.com:9443/": "9443", "https://203.0.113.1:9443/": ""} {
		if rec := call(g.IPHandler(), "GET", path, nil, map[string]string{ipPortHeader: port}); rec.Code != 404 {
			t.Fatalf("unmapped IP entry accepted: %s %s", path, port)
		}
	}
	backend.Close()
	g.checkBackends(context.Background())
	rec = call(g.PublicHandler(), "GET", "http://app.example.com/", nil, nil)
	if rec.Code != 503 {
		t.Fatal("failed backend was not excluded")
	}
}

func TestIPOnlyRuleAndPortReservation(t *testing.T) {
	g := newTestGateway(t)
	g.config.IPListen = "127.0.0.1:8081"
	cookie, csrf := login(t, g)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	rule := ProxyRule{Name: "IP only", IPPort: 9443, Enabled: true, PreserveHost: true, Algorithm: "round_robin", HealthPath: "/", Backends: []Backend{{NodeID: "office", Target: "http://127.0.0.1:8000", Weight: 1}}}
	rule.IPDefault = true
	rec := call(g.ConsoleHandler(), "POST", "/api/proxies", rule, headers)
	if rec.Code != 200 {
		t.Fatalf("IP-only rule rejected: %d %s", rec.Code, rec.Body)
	}
	stored := g.store.snapshot().Rules[0]
	if stored.Domains == nil || healthHost(stored) != "" {
		t.Fatal("IP-only health check requires a domain")
	}
	if rec := call(g.ConsoleHandler(), "POST", "/api/proxies", rule, headers); rec.Code != 400 {
		t.Fatal("duplicate IP port accepted")
	}
	rule.IPPort = 9444
	if rec := call(g.ConsoleHandler(), "POST", "/api/proxies", rule, headers); rec.Code != 400 {
		t.Fatal("duplicate default IP entry accepted")
	}
	rule.IPDefault = false
	if rec := call(g.ConsoleHandler(), "POST", "/api/proxies/"+stored.ID+"/toggle", map[string]bool{}, headers); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if rec := call(g.IPHandler(), "GET", "https://203.0.113.1:9443/", nil, map[string]string{ipPortHeader: "9443"}); rec.Code != 404 {
		t.Fatal("disabled IP route remained accessible")
	}
	rule.IPPort = 8443
	if rec := call(g.ConsoleHandler(), "POST", "/api/proxies", rule, headers); rec.Code != 400 {
		t.Fatal("console port accepted as an IP entry")
	}
	rule.IPPort = 0
	if rec := call(g.ConsoleHandler(), "POST", "/api/proxies", rule, headers); rec.Code != 400 {
		t.Fatal("rule with no entry accepted")
	}
	c := g.config
	c.IPListen = "0.0.0.0:8081"
	if c.Validate() == nil {
		t.Fatal("IP application listener exposed on all interfaces")
	}
}
func TestCertificateValidationBeforeExternalAction(t *testing.T) {
	g := newTestGateway(t)
	cookie, csrf := login(t, g)
	for _, body := range []map[string]any{{"domain": "bad;domain", "email": "a@example.com", "agree_tos": true}, {"domain": "app.example.com", "email": "a@example.com", "agree_tos": false}} {
		rec := call(g.ConsoleHandler(), "POST", "/api/certificates", body, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
		if rec.Code != 400 {
			t.Fatal("invalid certificate request accepted")
		}
	}
	if len(g.store.snapshot().Certificates) != 0 {
		t.Fatal("invalid request created a certificate job")
	}
}
func TestConsoleAssets(t *testing.T) {
	g := newTestGateway(t)
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		rec := call(g.ConsoleHandler(), "GET", path, nil, nil)
		body, _ := io.ReadAll(rec.Result().Body)
		if rec.Code != 200 || len(body) == 0 {
			t.Fatalf("missing asset %s", path)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatal("missing CSP")
		}
	}
}

func TestDNSViewsAndCredentialValidation(t *testing.T) {
	g := newTestGateway(t)
	g.config.CertificateHelper = "/test/helper-must-not-run"
	g.config.DNSJobsPath = filepath.Join(t.TempDir(), "dns-jobs")
	job := strings.Repeat("a", 48)
	challenge := DNSChallenge{ID: strings.Repeat("b", 32), RecordName: "_acme-challenge.example.com", RecordType: "TXT", RecordValue: strings.Repeat("A", 43), Status: "waiting_dns", ExpiresAt: time.Now().Add(time.Minute)}
	directory := filepath.Join(g.dnsJobsPath(), job)
	if err := os.MkdirAll(directory, 0750); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(challenge)
	if err := os.WriteFile(filepath.Join(directory, "challenge.json"), data, 0640); err != nil {
		t.Fatal(err)
	}
	certs := g.certificateViews([]Certificate{{Domain: "example.com", Status: "issuing", Method: "dns_manual", JobID: job}})
	if certs[0].Status != "waiting_dns" || certs[0].Challenge.RecordValue != challenge.RecordValue {
		t.Fatal("manual challenge not exposed")
	}
	certs = g.certificateViews([]Certificate{{Status: "failed", Method: "dns_manual", JobID: job}})
	if certs[0].Challenge != nil {
		t.Fatal("finished task exposed stale challenge")
	}
	cookie, csrf := login(t, g)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	for path, body := range map[string]any{
		"/api/dns/providers":                map[string]string{"provider": "alidns", "zone": "example.com", "access_key_id": "short", "access_key_secret": "short"},
		"/api/certificates/dns/bad/confirm": map[string]string{"challenge_id": "bad"},
	} {
		if rec := call(g.ConsoleHandler(), "POST", path, body, headers); rec.Code != 400 {
			t.Fatalf("invalid DNS input accepted: %s %d", path, rec.Code)
		}
	}
	if rec := call(g.ConsoleHandler(), "POST", "/api/certificates", map[string]any{"domain": "*.example.com", "email": "a@example.com", "agree_tos": true, "method": "dns_alidns", "dns_zone": "example.com"}, headers); rec.Code != 400 {
		t.Fatalf("unconfigured provider validation: HTTP %d %s", rec.Code, rec.Body)
	}
}

func TestWildcardCertificateCoverage(t *testing.T) {
	for host, want := range map[string]bool{"app.example.com": true, "example.com": false, "a.b.example.com": false, "app.example.com.evil.test": false} {
		if got := certificateCovers("*.example.com", host); got != want {
			t.Errorf("wildcard covers %s: got %v", host, got)
		}
	}
	if !certificateCovers("example.com", "example.com") {
		t.Fatal("exact certificate does not cover host")
	}
}
