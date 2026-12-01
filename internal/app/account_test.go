package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"stunturn/internal/storage"
)

func TestConsoleAccountRotationPersistenceAndSessionRevocation(t *testing.T) {
	for _, kind := range []string{"node", "gateway"} {
		t.Run(kind, func(t *testing.T) {
			var handler http.Handler
			var auth *consoleAuth
			var restart func() *consoleAuth
			if kind == "node" {
				m := managerFixture(t)
				handler = m.Handler()
				auth = m.auth
				restart = func() *consoleAuth {
					n, e := NewClientManager(m.config)
					if e != nil {
						t.Fatal(e)
					}
					return n.auth
				}
			} else {
				g := newTestGateway(t)
				handler = g.ConsoleHandler()
				auth = g.auth
				restart = func() *consoleAuth {
					n, e := NewGateway(g.config)
					if e != nil {
						t.Fatal(e)
					}
					return n.auth
				}
			}
			rec := call(handler, "POST", "/api/login", map[string]string{"username": "admin", "password": "test-password"}, nil)
			if rec.Code != 200 {
				t.Fatal(rec.Body.String())
			}
			var s map[string]string
			json.Unmarshal(rec.Body.Bytes(), &s)
			headers := map[string]string{"Cookie": rec.Result().Cookies()[0].String(), "X-CSRF-Token": s["csrf_token"]}
			body := map[string]string{"username": "operator", "current_password": "wrong", "password": "new-test-password-42"}
			if got := call(handler, "PUT", "/api/account", body, headers).Code; got != 403 {
				t.Fatal("wrong password", got)
			}
			body["current_password"] = "test-password"
			if got := call(handler, "PUT", "/api/account", body, nil).Code; got != 401 {
				t.Fatal("anonymous change", got)
			}
			invalid := map[string]string{"Cookie": headers["Cookie"], "X-CSRF-Token": "invalid"}
			if got := call(handler, "PUT", "/api/account", body, invalid).Code; got != 403 {
				t.Fatal("csrf", got)
			}
			if rec = call(handler, "PUT", "/api/account", body, headers); rec.Code != 200 {
				t.Fatal(rec.Code, rec.Body.String())
			}
			if call(handler, "GET", "/api/session", nil, headers).Code != 401 {
				t.Fatal("old session valid")
			}
			if call(handler, "POST", "/api/login", map[string]string{"username": "admin", "password": "test-password"}, nil).Code != 401 {
				t.Fatal("old credentials valid")
			}
			if call(handler, "POST", "/api/login", map[string]string{"username": "operator", "password": body["password"]}, nil).Code != 200 {
				t.Fatal("new credentials rejected")
			}
			persisted := restart()
			if persisted.user() != "operator" || !persisted.verifyPassword(body["password"]) {
				t.Fatal("rotation not persistent")
			}
			data, err := os.ReadFile(auth.path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), body["password"]) {
				t.Fatal("plaintext password persisted")
			}
			info, _ := os.Stat(auth.path)
			if info.Mode().Perm() != 0600 {
				t.Fatal(info.Mode())
			}
			// A malformed override must never fall back to the old deployment password.
			os.WriteFile(auth.path, []byte(`{"schema":9}`), 0600)
			fresh := newConsoleAuth(testConfig(t))
			if fresh.loadAccount(auth.path, "") == nil {
				t.Fatal("corrupt override accepted")
			}
		})
	}
}

func TestConsoleAccountFailedSaveAndLoginRace(t *testing.T) {
	m := managerFixture(t)
	headers := clientLogin(t, m)
	m.auth.path = filepath.Join(t.TempDir(), "missing", "account.json")
	os.WriteFile(filepath.Dir(m.auth.path), []byte("file"), 0600)
	body := map[string]string{"username": "new-admin", "current_password": "test-password", "password": "updated-test-password"}
	if got := call(m.Handler(), "PUT", "/api/account", body, headers).Code; got != 500 {
		t.Fatal(got)
	}
	if m.auth.user() != "admin" || !m.auth.verifyPassword("test-password") || call(m.Handler(), "GET", "/api/session", nil, headers).Code != 200 {
		t.Fatal("failed save changed account")
	}
	m.auth.path = filepath.Join(t.TempDir(), "account.json")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { m.auth.login(httptest.NewRecorder(), "admin", "test-password") })
	}
	rec := call(m.Handler(), "PUT", "/api/account", body, headers)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	wg.Wait()
	m.auth.mu.Lock()
	defer m.auth.mu.Unlock()
	if len(m.auth.sessions) != 0 {
		t.Fatal("old login raced credential rotation")
	}
}

func TestExplicitAccountRequired(t *testing.T) {
	m := managerFixture(t)
	c := m.config
	c.AccountPath = filepath.Join(t.TempDir(), "required-account.json")
	if _, err := NewClientManager(c); err == nil {
		t.Fatal("missing explicit account accepted")
	}
	if err := storage.WriteJSON(c.AccountPath, consoleAccount{1, "owner", c.PasswordSalt, c.PasswordHash}); err != nil {
		t.Fatal(err)
	}
	if n, err := NewClientManager(c); err != nil || n.auth.user() != "owner" {
		t.Fatal(err)
	}
}
