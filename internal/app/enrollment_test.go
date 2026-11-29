package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"stunturn/internal/security"
)

func enrollmentFixture(t *testing.T) (*Gateway, *httptest.Server) {
	t.Helper()
	c := testConfig(t)
	c.Nodes = map[string]NodePolicy{}
	c.EnrollmentCertificate = filepath.Join(t.TempDir(), "console.crt")
	g, err := NewGateway(c)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(g.ConsoleHandler())
	if err = os.WriteFile(c.EnrollmentCertificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.closeReverse(); ts.Close() })
	return g, ts
}
func mintInvite(t *testing.T, g *Gateway) string {
	t.Helper()
	cookie, csrf := login(t, g)
	rec := call(g.ConsoleHandler(), "POST", "/api/nodes/join-codes", map[string]any{}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var data struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	return data.Code
}
func signedEnrollment(code string, key ed25519.PrivateKey) enrollmentRequest {
	return enrollmentRequest{Code: code, Name: "测试内网节点", PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), Proof: ed25519.Sign(key, []byte("stunturn-enroll-v1:"+code))}
}
func TestInviteAuthorizationIdentityReuseAndPersistence(t *testing.T) {
	g, _ := enrollmentFixture(t)
	if rec := call(g.ConsoleHandler(), "POST", "/api/nodes/join-codes", nil, nil); rec.Code != 401 {
		t.Fatal("invite exposed anonymously")
	}
	cookie, _ := login(t, g)
	if rec := call(g.ConsoleHandler(), "POST", "/api/nodes/join-codes", map[string]any{}, map[string]string{"Cookie": cookie}); rec.Code != 403 {
		t.Fatal("invite creation accepted without CSRF")
	}
	code := mintInvite(t, g)
	_, key, _ := ed25519.GenerateKey(nil)
	input := signedEnrollment(code, key)
	rec := call(g.ConsoleHandler(), "POST", "/node-api/enroll", input, nil)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var first enrollmentResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &first)
	if rec := call(g.ConsoleHandler(), "POST", "/node-api/enroll", input, nil); rec.Code != 200 {
		t.Fatal("same identity cannot recover lost enrollment response")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if rec := call(g.ConsoleHandler(), "POST", "/node-api/enroll", signedEnrollment(code, other), nil); rec.Code != 401 {
		t.Fatal("used code accepted by another device")
	}
	bad := input
	bad.Proof = make([]byte, ed25519.SignatureSize)
	if rec := call(g.ConsoleHandler(), "POST", "/node-api/enroll", bad, nil); rec.Code != 400 {
		t.Fatal("invalid identity proof accepted")
	}
	raw, err := os.ReadFile(g.config.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(code)) {
		t.Fatal("plaintext enrollment code persisted")
	}
	reopened, err := NewGateway(g.config)
	if err != nil {
		t.Fatal(err)
	}
	if nodes := reopened.nodes(); len(nodes) != 1 || nodes[0].Online {
		t.Fatal("persisted node should await a new connection")
	}
	rec = call(g.ConsoleHandler(), "GET", "/api/state", nil, map[string]string{"Cookie": cookie})
	for _, secret := range []string{first.Token, sessionKey(code), input.PublicKey} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatal("enrollment secret leaked in console state")
		}
	}
	code2 := mintInvite(t, g)
	rec = call(g.ConsoleHandler(), "POST", "/node-api/enroll", signedEnrollment(code2, key), nil)
	var renewed enrollmentResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &renewed)
	if rec.Code != 200 || renewed.NodeID != first.NodeID || renewed.Token == first.Token {
		t.Fatal("re-enrollment must rotate credentials and retain node identity")
	}
	g.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if rec := call(g.ConsoleHandler(), "POST", "/node-api/enroll", signedEnrollment(code2, key), nil); rec.Code != 401 {
		t.Fatal("expired code accepted")
	}
}
func TestConcurrentInviteRedeemOnlyOneDevice(t *testing.T) {
	g, _ := enrollmentFixture(t)
	code := mintInvite(t, g)
	var wg sync.WaitGroup
	results := make(chan int, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, key, _ := ed25519.GenerateKey(nil)
			results <- call(g.ConsoleHandler(), "POST", "/node-api/enroll", signedEnrollment(code, key), nil).Code
		}()
	}
	wg.Wait()
	close(results)
	accepted := 0
	for status := range results {
		if status == 200 {
			accepted++
		} else if status != 401 {
			t.Fatal(status)
		}
	}
	if accepted != 1 || len(g.store.snapshot().Nodes) != 1 {
		t.Fatal("one invitation created multiple nodes")
	}
}
func managerFixture(t *testing.T) *ClientManager {
	t.Helper()
	c := testConfig(t)
	m, err := NewClientManager(ClientConfig{Listen: "127.0.0.1:18443", StatePath: filepath.Join(t.TempDir(), "client.json"), Certificate: "test.crt", PrivateKey: "test.key", PasswordSalt: c.PasswordSalt, PasswordHash: c.PasswordHash})
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func clientLogin(t *testing.T, m *ClientManager) map[string]string {
	t.Helper()
	rec := call(m.Handler(), "POST", "/api/login", map[string]string{"username": "admin", "password": "test-password"}, nil)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var data map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &data)
	cookie := rec.Result().Cookies()[0]
	return map[string]string{"Cookie": cookie.Name + "=" + cookie.Value, "X-CSRF-Token": data["csrf_token"]}
}
func waitFor(t *testing.T, check func() bool) {
	t.Helper()
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		if check() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("timed out waiting for node state")
}
func TestClientPinAuthenticationAndPrivateState(t *testing.T) {
	g, ts := enrollmentFixture(t)
	m := managerFixture(t)
	if rec := call(m.Handler(), "GET", "/api/state", nil, nil); rec.Code != 401 {
		t.Fatal("local state exposed anonymously")
	}
	headers := clientLogin(t, m)
	if rec := call(m.Handler(), "POST", "/api/reconnect", map[string]any{}, map[string]string{"Cookie": headers["Cookie"]}); rec.Code != 403 {
		t.Fatal("local mutation accepted without CSRF")
	}
	code := mintInvite(t, g)
	parts := strings.Split(code, ".")
	parts[1] = strings.Repeat("0", 64)
	bad := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": ts.URL, "name": "节点", "code": strings.Join(parts, ".")}, headers)
	if bad.Code != 502 || m.snapshot().Token != "" || len(g.store.snapshot().Nodes) != 0 {
		t.Fatal("wrong TLS pin accepted or credentials persisted")
	}
	if _, err := security.NormalizeOrigin(strings.Replace(ts.URL, "https://", "http://", 1)); err == nil {
		t.Fatal("unencrypted enrollment allowed")
	}
	if rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": ts.URL, "name": "节点", "code": code}, headers); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	stored := m.snapshot()
	info, err := os.Stat(m.config.StatePath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe client state permissions", err)
	}
	rec := call(m.Handler(), "GET", "/api/state", nil, headers)
	if strings.Contains(rec.Body.String(), stored.Token) || strings.Contains(rec.Body.String(), base64.StdEncoding.EncodeToString(stored.IdentityKey)) {
		t.Fatal("local state API exposes credentials")
	}
}
func TestJoinedNodeHTTPWebSocketReconnectAndRevocation(t *testing.T) {
	g, ts := enrollmentFixture(t)
	m := managerFixture(t)
	headers := clientLogin(t, m)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.maintain(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("client maintainer did not stop")
		}
	})
	code := mintInvite(t, g)
	if rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": ts.URL, "name": "业务节点", "code": code}, headers); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	waitFor(t, func() bool { nodes := g.nodes(); return len(nodes) == 1 && nodes[0].Online })
	id := m.snapshot().NodeID
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(tunnelTokenHeader) != "" {
			t.Error("node token leaked to backend")
		}
		if r.URL.Path == "/ws" {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			kind, data, err := c.Read(r.Context())
			if err == nil {
				_ = c.Write(r.Context(), kind, data)
			}
			return
		}
		if r.URL.Path == "/healthz" {
			w.WriteHeader(200)
			return
		}
		_, _ = io.Copy(w, r.Body)
	}))
	defer backend.Close()
	rule := ProxyRule{ID: "test-reverse", Name: "反向连接业务", Domains: []string{"reverse.example.com"}, Algorithm: "round_robin", Enabled: true, HealthPath: "/healthz", Backends: []Backend{{NodeID: id, Target: backend.URL, Weight: 1}}}
	if err := g.store.update(func(d *DiskState) error { d.Rules = append(d.Rules, rule); return nil }); err != nil {
		t.Fatal(err)
	}
	g.checkBackends(ctx)
	payload := map[string]string{"message": "actual reverse-tunnel payload"}
	rec := call(g.PublicHandler(), "POST", "http://reverse.example.com/echo?test=1", payload, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), payload["message"]) {
		t.Fatal("HTTP did not traverse the joined node", rec.Code, rec.Body.String())
	}
	public := httptest.NewServer(g.PublicHandler())
	defer public.Close()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(public.URL, "http")+"/ws", &websocket.DialOptions{Host: "reverse.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if err = ws.Write(ctx, websocket.MessageText, []byte("websocket-through-node")); err != nil {
		t.Fatal(err)
	}
	_, data, err := ws.Read(ctx)
	if err != nil || string(data) != "websocket-through-node" {
		t.Fatal("WebSocket forwarding failed", err)
	}
	_ = ws.CloseNow()
	restarted, err := NewClientManager(m.config)
	if err != nil || restarted.snapshot().Token != m.snapshot().Token {
		t.Fatal("client identity not persistent", err)
	}
	g.disconnectNode(id)
	waitFor(t, func() bool { return len(g.nodes()) == 1 && g.nodes()[0].Online })
	admin, csrf := login(t, g)
	rec = call(g.ConsoleHandler(), "DELETE", "/api/nodes/"+id, nil, map[string]string{"Cookie": admin, "X-CSRF-Token": csrf})
	if rec.Code != 400 {
		t.Fatal("removed node while rules referenced it")
	}
	if err := g.store.update(func(d *DiskState) error { d.Rules = []ProxyRule{}; return nil }); err != nil {
		t.Fatal(err)
	}
	rec = call(g.ConsoleHandler(), "DELETE", "/api/nodes/"+id, nil, map[string]string{"Cookie": admin, "X-CSRF-Token": csrf})
	if rec.Code != 200 || len(g.nodes()) != 0 {
		t.Fatal("node was not revoked")
	}
	rec = call(g.ConsoleHandler(), "POST", "/node-api/heartbeat", nil, map[string]string{"Authorization": "Bearer " + m.snapshot().Token, "X-Node-ID": id})
	if rec.Code != 401 {
		t.Fatal("revoked credentials still accepted")
	}
}
