package network

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDomainProxyFixedBoundary(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "broker.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("ambient credential forwarded")
		}
		w.Header().Set("X-Broker-Path", r.URL.Path)
		w.WriteHeader(200)
	})}
	go server.Serve(l)
	defer server.Close()
	h, closeProxy := domainProxy(context.Background(), socket, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(418) }))
	defer closeProxy()
	path := "/domains/" + strings.Repeat("a", 64) + "/" + strings.Repeat("b", 48)
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/domains", 200}, {"POST", "/domains/create", 200}, {"POST", "/domains/remove", 200}, {"GET", path + "/status", 200}, {"POST", path + "/apply", 200},
		{"GET", path + "/apply", 400}, {"POST", path + "/packets", 400}, {"GET", path + "/status?socket=/tmp/other", 400}, {"GET", "/domains/unknown", 400}, {"GET", "/status", 418},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("Cookie", "session=x")
		r.Header.Set("Authorization", "Bearer x")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			b, _ := io.ReadAll(w.Result().Body)
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, w.Code, b)
		}
	}
	disabled, closeDisabled := domainProxy(context.Background(), "", h)
	defer closeDisabled()
	w := httptest.NewRecorder()
	disabled.ServeHTTP(w, httptest.NewRequest("GET", "/domains", nil))
	if w.Code != 503 {
		t.Fatal("disabled namespace fallback")
	}
}
