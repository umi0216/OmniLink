package access

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"sync"
	"time"

	"stunturn/internal/transport/stream"
)

type StreamDial func(context.Context, string) (net.Conn, error)
type bufferedPeerConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedPeerConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c *bufferedPeerConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return c.Conn.Close()
}
func ServeProxy(ctx context.Context, c net.Conn, protocol string, dial StreamDial) {
	if dial == nil || (protocol != "http" && protocol != "socks5") {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if protocol == "socks5" {
		serveSOCKS(ctx, c, dial)
		return
	}
	serveHTTPProxy(ctx, c, dial)
}
func serveSOCKS(ctx context.Context, c net.Conn, dial StreamDial) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var greeting [2]byte
	if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	allowed := false
	for _, v := range methods {
		if v == 0 {
			allowed = true
		}
	}
	if !allowed {
		_, _ = c.Write([]byte{5, 255})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 || h[2] != 0 {
		return
	}
	response := func(code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if h[1] != 1 {
		response(7)
		return
	}
	host := ""
	switch h[3] {
	case 1, 4:
		n := 4
		if h[3] == 4 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil || n[0] == 0 {
			return
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		response(8)
		return
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return
	}
	out, err := dial(ctx, net.JoinHostPort(host, strconv.Itoa(int(port[0])*256+int(port[1]))))
	if err != nil {
		response(2)
		return
	}
	defer out.Close()
	response(0)
	_ = c.SetDeadline(time.Time{})
	stream.Bridge(ctx, c, out)
}

// A bounded HTTP server serves exactly this accepted local connection. Net/http
// supplies parsing, header limits, streaming bodies and hop-by-hop handling.
type proxyListener struct {
	conn     net.Conn
	done     chan struct{}
	once     sync.Once
	accepted bool
}

func (l *proxyListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return &proxyTrackedConn{Conn: l.conn, close: func() { l.once.Do(func() { close(l.done) }) }}, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *proxyListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *proxyListener) Addr() net.Addr { return l.conn.LocalAddr() }

type proxyTrackedConn struct {
	net.Conn
	close func()
}

func (c *proxyTrackedConn) Close() error { defer c.close(); return c.Conn.Close() }
func (c *proxyTrackedConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return c.Conn.Close()
}
func serveHTTPProxy(ctx context.Context, c net.Conn, dial StreamDial) {
	l := &proxyListener{conn: c, done: make(chan struct{})}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: false, ResponseHeaderTimeout: 30 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) { return dial(ctx, address) }}
	defer tr.CloseIdleConnections()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "CONNECT" {
			if _, _, err := net.SplitHostPort(r.Host); err != nil {
				http.Error(w, "CONNECT requires host:port", 400)
				return
			}
			out, err := dial(r.Context(), r.Host)
			if err != nil {
				http.Error(w, "Exit refused or unavailable", 502)
				return
			}
			defer out.Close()
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "Tunnel unavailable", 500)
				return
			}
			incoming, rw, err := hijacker.Hijack()
			if err != nil {
				return
			}
			defer incoming.Close()
			if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			if rw.Flush() != nil {
				return
			}
			_ = incoming.SetDeadline(time.Time{})
			stream.Bridge(ctx, &bufferedPeerConn{Conn: incoming, reader: rw.Reader}, out)
			return
		}
		if r.URL.Scheme != "http" || r.URL.Host == "" || r.URL.User != nil || r.URL.Opaque != "" {
			http.Error(w, "Use an absolute HTTP URL or CONNECT", 400)
			return
		}
		proxy := httputil.ReverseProxy{Transport: tr, Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.Header.Del("Proxy-Authorization")
			p.Out.Header.Del("Proxy-Connection")
			p.Out.Host = p.Out.URL.Host
		}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Exit refused or unavailable", 502)
		}}
		proxy.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close(); _ = c.Close(); _ = l.Close() })
	defer stop()
	if err := srv.Serve(l); err != nil && !errors.Is(err, net.ErrClosed) {
		_ = c.Close()
	}
	_ = srv.Close()
}
