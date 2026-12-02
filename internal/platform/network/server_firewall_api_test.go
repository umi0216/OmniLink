package network

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServerFirewallHelperProtocol(t *testing.T) {
	m, e := OpenServerFirewall(filepath.Join(t.TempDir(), "ledger"), &memoryServerFirewall{}, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	handler := ServerFirewallHandler(m, true, http.NotFoundHandler())
	for _, body := range []string{`{"command":"flush ruleset"}`, `{"policy":{"table":"filter"}}`, `{"policy":{"rules":[{"shell":"id"}]}}`} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("POST", "/server-firewall/plan", strings.NewReader(body)))
		if w.Code != 400 {
			t.Fatal("untyped privileged input accepted", w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	ServerFirewallHandler(m, false, http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("POST", "/server-firewall/plan", strings.NewReader(`{}`)))
	if w.Code != 409 {
		t.Fatal("opt-in bypass")
	}
	p, e := m.Plan(context.Background(), ServerFirewallDraft{Policy: serverPolicy()})
	if e != nil {
		t.Fatal(e)
	}
	s, e := m.Apply(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	// Disabling editing must not strand an already-running trial.
	b, _ := json.Marshal(map[string]string{"token": s.Pending.Next.Token})
	w = httptest.NewRecorder()
	ServerFirewallHandler(m, false, http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("POST", "/server-firewall/rollback", strings.NewReader(string(b))))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if _, _, e := Forward(context.Background(), "/unused.sock", "POST", "server-firewall/execute", nil); e == nil {
		t.Fatal("command forward allowed")
	}
}
