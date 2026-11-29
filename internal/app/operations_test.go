package app

import (
	"bytes"
	"context"
	"encoding/json"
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

	"stunturn/internal/operations"
)

func operationsFixture(t *testing.T) (*Gateway, *httptest.Server, string, string, string, string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("operations intentionally refuse root")
	}
	c := testConfig(t)
	c.Nodes = map[string]NodePolicy{}
	dirs := []string{t.TempDir(), t.TempDir()}
	for i, id := range []string{"node-a", "node-b"} {
		ops, err := operations.New(OperationsConfig{Enabled: true, Directory: dirs[i]})
		if err != nil {
			t.Fatal(err)
		}
		token := strings.Repeat(id, 8)
		agent := &Agent{config: AgentConfig{Token: token}, operations: ops}
		server := httptest.NewServer(agent.Handler())
		t.Cleanup(server.Close)
		c.Nodes[id] = NodePolicy{Token: token, AgentURL: server.URL}
	}
	g, err := NewGateway(c)
	if err != nil {
		t.Fatal(err)
	}
	// HTTP Server.Close does not wait for hijacked WebSocket handlers. Let
	// their deferred shell-close audit finish before removing the state dir.
	var handlers sync.WaitGroup
	handler := g.ConsoleHandler()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		server.Close()
		done := make(chan struct{})
		go func() { handlers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("operation handlers did not finish before fixture cleanup")
		}
	})
	cookie, csrf := login(t, g)
	return g, server, cookie, csrf, dirs[0], dirs[1]
}
func TestOperationsFilesIsolationAndCopy(t *testing.T) {
	_, srv, cookie, csrf, first, second := operationsFixture(t)
	do := func(method, target string, data []byte, auth, token bool) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+target, bytes.NewReader(data))
		if auth {
			req.Header.Set("Cookie", cookie)
		}
		if token {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	base := "/api/operations/node-a/"
	if r := do("GET", base+"files", nil, false, false); r.StatusCode != 401 {
		t.Fatal(r.Status)
	}
	if r := do("PUT", base+"file?path=bad", []byte("bad"), true, false); r.StatusCode != 403 {
		t.Fatal(r.Status)
	}
	payload := bytes.Repeat([]byte("binary\x00data"), 150000)
	if r := do("PUT", base+"file?path=sample.bin", payload, true, true); r.StatusCode != 201 {
		b, _ := io.ReadAll(r.Body)
		t.Fatal(r.Status, string(b))
	}
	if r := do("PUT", base+"file?path=sample.bin", []byte("overwrite"), true, true); r.StatusCode != 409 {
		t.Fatal(r.Status)
	}
	r := do("GET", base+"file?path=sample.bin", nil, true, false)
	data, _ := io.ReadAll(r.Body)
	if !bytes.Equal(data, payload) {
		t.Fatal("download mismatch")
	}
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("secret"), 0600)
	os.Symlink(outside, filepath.Join(first, "escape"))
	for _, p := range []string{"../secret", "/etc/passwd", "escape/secret", ".upload-private"} {
		r := do("GET", base+"file?path="+p, nil, true, false)
		if r.StatusCode < 400 {
			t.Fatal("escaped root", p)
		}
	}
	for _, p := range []string{"escape/new", "../new"} {
		r := do("PUT", base+"file?path="+p, []byte("bad"), true, true)
		if r.StatusCode < 400 {
			t.Fatal("write escaped root", p)
		}
	}
	body, _ := json.Marshal(map[string]string{"target_node": "node-b", "source_path": "sample.bin", "target_path": "copied.bin"})
	if r := do("POST", base+"copy", body, true, true); r.StatusCode != 201 {
		b, _ := io.ReadAll(r.Body)
		t.Fatal(r.Status, string(b))
	}
	data, err := os.ReadFile(filepath.Join(second, "copied.bin"))
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatal("node copy mismatch", err)
	}
	if r := do("POST", base+"directory?path=sub", nil, true, true); r.StatusCode != 201 {
		t.Fatal(r.Status)
	}
	// A truncated request must not commit or leave temporary files.
	ops, _ := operations.New(OperationsConfig{Enabled: true, Directory: first})
	req := httptest.NewRequest("PUT", "/operations/file?path=partial", io.MultiReader(strings.NewReader("partial"), brokenReader{}))
	rec := httptest.NewRecorder()
	ops.ServeHTTP(rec, req)
	if rec.Code < 400 {
		t.Fatal("partial upload committed")
	}
	entries, _ := os.ReadDir(first)
	for _, e := range entries {
		if e.Name() == "partial" || strings.HasPrefix(e.Name(), ".upload-") {
			t.Fatal("partial file retained")
		}
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func TestOperationsTerminalAuthPTYAndLogout(t *testing.T) {
	g, srv, cookie, csrf, _, _ := operationsFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dial := func(origin string) *websocket.Conn {
		t.Helper()
		c, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https")+"/api/operations/node-a/shell", &websocket.DialOptions{HTTPClient: srv.Client(), HTTPHeader: http.Header{"Cookie": {cookie}, "Origin": {origin}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.CloseNow() })
		return c
	}
	bad := dial(srv.URL)
	bad.Write(ctx, websocket.MessageText, []byte(`{"csrf_token":"wrong"}`))
	if _, _, err := bad.Read(ctx); err == nil {
		t.Fatal("shell accepted wrong csrf")
	}
	c := dial(srv.URL)
	auth, _ := json.Marshal(map[string]string{"csrf_token": csrf})
	if err := c.Write(ctx, websocket.MessageText, auth); err != nil {
		t.Fatal(err)
	}
	c.Write(ctx, websocket.MessageText, []byte(`{"cols":93,"rows":31}`))
	c.Write(ctx, websocket.MessageBinary, []byte("printf '__PTY_%s__\\n' READY; stty size\n"))
	var out strings.Builder
	for !strings.Contains(out.String(), "__PTY_READY__") || !strings.Contains(out.String(), "31 93") {
		_, p, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err, out.String())
		}
		out.Write(p)
	}
	c.Write(ctx, websocket.MessageBinary, []byte("sleep 60\n"))
	time.Sleep(100 * time.Millisecond)
	c.Write(ctx, websocket.MessageBinary, []byte{3})
	c.Write(ctx, websocket.MessageBinary, []byte("printf '__CTRL_%s__\\n' OK\n"))
	for !strings.Contains(out.String(), "__CTRL_OK__") {
		_, p, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err, out.String())
		}
		out.Write(p)
	}
	req := httptest.NewRequest("POST", "https://console/api/logout", nil)
	req.Header.Set("Cookie", cookie)
	g.auth.logout(httptest.NewRecorder(), req)
	for {
		_, _, err := c.Read(ctx)
		if err != nil {
			break
		}
	}
	if ctx.Err() != nil {
		t.Fatal("logout did not close terminal")
	}
}

func TestOperationsNodeAuthAndShellLimit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires ordinary account")
	}
	ops, err := operations.New(OperationsConfig{Enabled: true, Directory: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("secret", 8)
	agent := &Agent{config: AgentConfig{Token: token}, operations: ops}
	srv := httptest.NewServer(agent.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/operations/info")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatal("node operations lacked token protection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func() (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/operations/shell", &websocket.DialOptions{HTTPHeader: http.Header{tunnelTokenHeader: {token}}})
	}
	first, _, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer first.CloseNow()
	second, _, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer second.CloseNow()
	third, resp, err := dial()
	if err == nil {
		third.CloseNow()
		t.Fatal("shell limit bypassed")
	}
	if resp == nil || resp.StatusCode != 429 {
		t.Fatal("expected capacity rejection", err)
	}
	first.CloseNow()
	second.CloseNow()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, _, err := dial()
		if err == nil {
			c.CloseNow()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("disconnected sessions did not release shell slots")
}
