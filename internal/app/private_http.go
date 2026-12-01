package app

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"stunturn/internal/observability"
	"sync"
	"sync/atomic"
	"time"

	"stunturn/internal/certificates"
)

const privateHTTPFeature = "private-http-v1"

func (m *ClientManager) privateHTTPSequence(service string) *atomic.Uint64 {
	p := m.peering
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.httpSequences == nil {
		p.httpSequences = map[string]*atomic.Uint64{}
	}
	if p.httpSequences[service] == nil {
		p.httpSequences[service] = &atomic.Uint64{}
	}
	return p.httpSequences[service]
}

// A private HTTP executor consumes an authenticated stream. It never binds an
// OS port: possession of a route or a spoofed source header is not membership.
func (m *ClientManager) dialFixedTarget(lifetime, setup context.Context, rule PeerRule, target string) (net.Conn, error) {
	if rule.ServicePolicy == nil || rule.ServicePolicy.HTTP == nil {
		if !m.publicTargetAllowed(target) {
			return nil, errors.New("private binding cannot be re-exported")
		}
		return (&net.Dialer{}).DialContext(setup, "tcp", target)
	}
	if err := m.checkFixedService(rule, target); err != nil {
		return nil, err
	}
	policy := *rule.ServicePolicy.HTTP
	var certificate *tls.Certificate
	if policy.TLS {
		c, _, err := m.selectCertificate(certificates.Selection{Asset: policy.CertificateAsset, Domain: policy.Domain, Usage: "ingress"})
		if err != nil {
			return nil, err
		}
		certificate = c
	}
	sequence := m.privateHTTPSequence(rule.Service)
	client, server := net.Pipe()
	listener := &privateHTTPListener{conn: &privateHTTPConn{Conn: server, done: make(chan struct{})}}
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := m.checkFixedService(rule, target); err != nil {
			return nil, err
		}
		if !m.publicTargetAllowed(address) {
			return nil, errors.New("private binding cannot be re-exported")
		}
		return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, address)
	}, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 2}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w, finish := observability.Access(w, r, rule.Service, rule.Consumer)
		defer finish()
		if m.checkFixedService(rule, target) != nil {
			http.Error(w, "access revoked", http.StatusForbidden)
			return
		}
		if r.Method == "CONNECT" {
			http.Error(w, "method not allowed", 405)
			return
		}
		host := r.Host
		if h, _, e := net.SplitHostPort(host); e == nil {
			host = h
		}
		if policy.Domain != "" && !strings.EqualFold(host, policy.Domain) || !strings.HasPrefix(r.URL.Path, policy.Path) {
			http.NotFound(w, r)
			return
		}
		if policy.TLS {
			if _, _, e := m.selectCertificate(certificates.Selection{Asset: policy.CertificateAsset, Domain: policy.Domain, Usage: "ingress"}); e != nil {
				http.Error(w, "certificate authorization unavailable", 503)
				return
			}
		}
		total := 0
		for _, b := range policy.Backends {
			total += b.Weight
		}
		pick := int(sequence.Add(1)-1) % total
		backend := policy.Backends[0]
		for _, b := range policy.Backends {
			if pick < b.Weight {
				backend = b
				break
			}
			pick -= b.Weight
		}
		if !m.publicTargetAllowed(backend.Target) {
			http.Error(w, "private binding cannot be re-exported", 403)
			return
		}
		slog.Info("private proxy request", "source_node", rule.Consumer, "provider", rule.Provider, "service", rule.Service, "grant", rule.ResourceGrant.Ref.ID, "method", r.Method)
		upstream := &url.URL{Scheme: backend.Scheme, Host: backend.Target}
		// Separate transports per TLS name to prevent cross-backend TLS policy reuse.
		tr := transport
		if backend.TLSName != "" {
			tr = transport.Clone()
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: backend.TLSName}
			defer tr.CloseIdleConnections()
		}
		proxy := &httputil.ReverseProxy{Transport: tr, FlushInterval: -1, Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(upstream)
			if policy.StripPrefix {
				p.Out.URL.Path = "/" + strings.TrimPrefix(strings.TrimPrefix(p.In.URL.Path, policy.Path), "/")
				p.Out.URL.RawPath = ""
			}
			for k := range p.Out.Header {
				if strings.EqualFold(k, "Forwarded") || strings.HasPrefix(strings.ToLower(k), "x-forwarded-") || strings.HasPrefix(strings.ToLower(k), "x-omnilink-") {
					p.Out.Header.Del(k)
				}
			}
			p.Out.Header.Set("X-OmniLink-Source-Node", rule.Consumer)
			p.Out.Header.Set("X-Forwarded-Host", p.In.Host)
			proto := "http"
			if policy.TLS {
				proto = "https"
			}
			p.Out.Header.Set("X-Forwarded-Proto", proto)
			if backend.TLSName != "" {
				p.Out.Host = backend.TLSName
			}
		}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) { http.Error(w, "backend unavailable", 502) }}
		proxy.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10, BaseContext: func(net.Listener) context.Context { return lifetime }}
	var ln net.Listener = listener
	if certificate != nil {
		ln = tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*certificate}})
	}
	stop := context.AfterFunc(lifetime, func() { listener.Close(); srv.Close() })
	go func() { defer stop(); defer transport.CloseIdleConnections(); defer srv.Close(); _ = srv.Serve(ln) }()
	return client, nil
}

type privateHTTPConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *privateHTTPConn) Close() error { c.once.Do(func() { close(c.done) }); return c.Conn.Close() }
func (c *privateHTTPConn) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if e != nil {
		var timeout net.Error
		if !errors.As(e, &timeout) || !timeout.Timeout() {
			c.Close()
		}
	}
	return n, e
}

type privateHTTPListener struct {
	conn     *privateHTTPConn
	accepted bool
}

func (l *privateHTTPListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.conn.done
	return nil, net.ErrClosed
}
func (l *privateHTTPListener) Close() error   { return l.conn.Close() }
func (l *privateHTTPListener) Addr() net.Addr { return l.conn.LocalAddr() }

// Block OmniLink-managed private bindings as public upstreams, including
// loopback aliases and a node's own interface addresses. This is not intended
// to constrain separate forwarding software run by the machine administrator.
func (m *ClientManager) publicTargetAllowed(address string) bool {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	local := ip.IsLoopback() || ip.IsUnspecified()
	if !local {
		addrs, e := net.InterfaceAddrs()
		if e != nil {
			return false
		}
		for _, a := range addrs {
			v, _, e := net.ParseCIDR(a.String())
			if e == nil && v.Equal(ip) {
				local = true
				break
			}
		}
	}
	if !local {
		return true
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	for _, b := range m.bindings.disk.Bindings {
		_, p, e := net.SplitHostPort(b.Access.Listen)
		if e != nil || p != port {
			continue
		}
		if m.bindings.privateBindings[b.Ref.ID] {
			return false
		}
		g, ok := m.bindings.view.grant(b.Grant)
		if !ok {
			continue
		}
		s, ok := m.bindings.view.service(g.Service)
		if ok && s.Local.HTTP != nil {
			return false
		}
	}
	return true
}
