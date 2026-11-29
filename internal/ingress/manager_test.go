package ingress

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNodeIngressPathBalanceRevocationAndConflict(t *testing.T) {
	var mu sync.Mutex
	services := map[string]string{}
	config := Config{Enabled: true, StateFile: filepath.Join(t.TempDir(), "ingresses.json"), Resolve: func(b Backend) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		v, ok := services[b.LocalService]
		return v, ok
	}}
	p, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "a:"+r.URL.RequestURI()) }))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "b:"+r.URL.RequestURI()) }))
	defer b.Close()
	services["a"] = strings.TrimPrefix(a.URL, "http://")
	services["b"] = strings.TrimPrefix(b.URL, "http://")
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	address := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for {
		p.mu.Lock()
		started := p.ctx != nil
		p.mu.Unlock()
		if started {
			break
		}
		time.Sleep(time.Millisecond)
	}
	rule := Rule{ID: "test", Name: "erp", Listen: address, Domain: "app.example.com", Path: "/erp", StripPrefix: true, Enabled: true, Backends: []Backend{{LocalService: "a", Scheme: "http", Weight: 1}, {LocalService: "b", Scheme: "http", Weight: 2}}}
	p.mu.Lock()
	err = p.applyLocked([]Rule{rule}, true)
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, string) {
		req, _ := http.NewRequest("GET", "http://"+address+path, nil)
		req.Host = "app.example.com"
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for _, want := range []string{"a:/users?q=1", "b:/users?q=1", "b:/users?q=1"} {
		code, body := get("/erp/users?q=1")
		if code != 200 || body != want {
			t.Fatalf("%d %s", code, body)
		}
	}
	if code, _ := get("/erpx"); code != 404 {
		t.Fatal(code)
	}
	// Failed new listener must leave the existing route working.
	occupied, _ := net.Listen("tcp", "127.0.0.1:0")
	defer occupied.Close()
	other := rule
	other.ID = "other"
	other.Listen = occupied.Addr().String()
	p.mu.Lock()
	err = p.applyLocked([]Rule{rule, other}, true)
	p.mu.Unlock()
	if err == nil {
		t.Fatal("occupied listener accepted")
	}
	if code, _ := get("/erp"); code != 200 {
		t.Fatal(code)
	}
	mu.Lock()
	services = nil
	mu.Unlock()
	if code, _ := get("/erp"); code != 503 {
		t.Fatal("withdrawn local service was proxied")
	}
	reloaded, e := New(config)
	if e != nil || len(reloaded.rules) != 1 {
		t.Fatal(e, "configuration lost")
	}
}

func TestDisabledIngressDoesNotRestoreListeners(t *testing.T) {
	p, err := New(Config{StateFile: filepath.Join(t.TempDir(), "ingresses.json"), Enabled: false, Resolve: func(Backend) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	// Keep a foreign listener reserved. Closing an ephemeral port then dialing it
	// can observe another test process (or a TCP self-connect), not this manager.
	foreign, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	p.rules = []Rule{{ID: "disabled", Name: "saved", Enabled: true, Listen: foreign.Addr().String(), Path: "/", Backends: []Backend{{LocalService: "missing", Scheme: "http", Weight: 1}}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	until := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(until) {
		p.mu.Lock()
		listeners, lastError := len(p.listeners), p.lastError
		p.mu.Unlock()
		if listeners != 0 || lastError != "" {
			t.Fatal("disabled ingress attempted to restore listeners", listeners, lastError)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
