package network

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// The destination is operator configuration, never a caller-supplied path.
// All clients have already passed the helper's Unix peer-credential check.
func ipsecProxy(parent context.Context, socket string, fallback http.Handler) (http.Handler, func()) {
	ctx, cancel := context.WithCancel(parent)
	t := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(c, "unix", socket)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		return &ipsecProxyConn{Conn: conn, stop: stop}, nil
	}, ResponseHeaderTimeout: 5 * time.Second}
	p := &httputil.ReverseProxy{Transport: t, Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.URL.Scheme = "http"
		r.Out.URL.Host = "ipsec.local"
		r.Out.URL.Path = strings.TrimPrefix(r.In.URL.Path, "/ipsec")
		r.Out.URL.RawPath = ""
		r.Out.URL.RawQuery = ""
		r.Out.Host = "ipsec.local"
		r.Out.Header.Del("Cookie")
		r.Out.Header.Del("Authorization")
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { http.Error(w, "IPsec manager unavailable", 503) }}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ipsec/status" || r.URL.Path == "/ipsec/session" {
			if socket == "" || r.Method != "GET" {
				http.Error(w, "IPsec manager disabled", 503)
				return
			}
			p.ServeHTTP(w, r)
			return
		}
		fallback.ServeHTTP(w, r)
	})
	return h, func() { cancel(); t.CloseIdleConnections() }
}

type ipsecProxyConn struct {
	net.Conn
	stop func() bool
}

func (c *ipsecProxyConn) Close() error { c.stop(); return c.Conn.Close() }
