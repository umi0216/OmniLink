package network

import (
	"context"
	"github.com/coder/websocket"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestIPsecProxyUsesOnlyConfiguredSocketAndClosesUpgrades(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(t.TempDir(), "broker.sock")
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	closed := make(chan struct{})
	upstream := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/session" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("proxy forwarded untrusted routing/credentials")
			http.Error(w, "invalid", 400)
			return
		}
		ws, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		defer ws.CloseNow()
		defer close(closed)
		kind, b, e := ws.Read(ctx)
		if e == nil {
			_ = ws.Write(ctx, kind, b)
			_, _, _ = ws.Read(ctx)
		}
	})}
	serverDone := make(chan struct{})
	go func() { defer close(serverDone); _ = upstream.Serve(l) }()
	defer func() { upstream.Close(); <-serverDone }()
	h, stop := ipsecProxy(ctx, socket, http.NotFoundHandler())
	defer stop()
	s := httptest.NewServer(h)
	defer s.Close()
	requestCtx, end := context.WithTimeout(ctx, 5*time.Second)
	defer end()
	ws, _, e := websocket.Dial(requestCtx, s.URL+"/ipsec/session?socket=/untrusted", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": []string{"Bearer private"}, "Cookie": []string{"secret"}}})
	if e != nil {
		t.Fatal(e)
	}
	defer ws.CloseNow()
	if e = ws.Write(requestCtx, websocket.MessageBinary, []byte{1, 2, 3}); e != nil {
		t.Fatal(e)
	}
	_, b, e := ws.Read(requestCtx)
	if e != nil || len(b) != 3 {
		t.Fatal("upgrade not forwarded", e)
	}
	stop()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("helper exit retained IPsec upgrade")
	}
}
func TestIPsecProxyDisabledAndUnknownPaths(t *testing.T) {
	h, stop := ipsecProxy(context.Background(), "", http.NotFoundHandler())
	defer stop()
	for path, want := range map[string]int{"/ipsec/session": 503, "/ipsec/status": 503, "/ipsec/untrusted": 404} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", path, nil))
		if r.Code != want {
			t.Fatal(path, r.Code)
		}
		body, _ := io.ReadAll(r.Result().Body)
		if len(body) > 256 {
			t.Fatal("unbounded error")
		}
	}
}
