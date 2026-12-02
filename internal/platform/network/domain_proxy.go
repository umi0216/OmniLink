package network

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"
	"time"
)

var domainActionPath = regexp.MustCompile(`^/domains/[a-f0-9]{64}/[a-f0-9]{48}/(status|firewall|packets|plan|apply|confirm|lease|recover|dns)$`)

// Domain proxy runs behind the existing service-UID credential listener. The
// separate root broker owns mount/setns capabilities; this helper gains none.
func domainProxy(parent context.Context, socket string, fallback http.Handler) (http.Handler, func()) {
	ctx, cancel := context.WithCancel(parent)
	transport := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(c, "unix", socket)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		return &ipsecProxyConn{Conn: conn, stop: stop}, nil
	}, ResponseHeaderTimeout: 40 * time.Second}
	proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(out *httputil.ProxyRequest) {
		out.Out.URL.Scheme = "http"
		out.Out.URL.Host = "network-domains"
		out.Out.Host = "network-domains"
		out.Out.Header.Del("Cookie")
		out.Out.Header.Del("Authorization")
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "namespace manager unavailable", 503)
	}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domains" && !strings.HasPrefix(r.URL.Path, "/domains/") {
			fallback.ServeHTTP(w, r)
			return
		}
		if socket == "" {
			http.Error(w, "namespace manager disabled", 503)
			return
		}
		valid := r.Method == "GET" && r.URL.Path == "/domains" || r.Method == "POST" && (r.URL.Path == "/domains/create" || r.URL.Path == "/domains/remove")
		if domainActionPath.MatchString(r.URL.Path) {
			action := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
			read := action == "status" || action == "firewall" || action == "packets"
			valid = read && r.Method == "GET" || !read && r.Method == "POST"
		}
		if !valid || r.URL.RawQuery != "" || r.URL.RawPath != "" {
			http.Error(w, "unsupported namespace action", 400)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	return h, func() { cancel(); transport.CloseIdleConnections() }
}
