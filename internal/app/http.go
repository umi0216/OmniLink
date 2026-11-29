package app

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/security"
)

const tunnelTokenHeader = "X-Stunturn-Token"
const targetHeader = "X-Stunturn-Target"
const originHostHeader = "X-Stunturn-Host"

func bearerOK(r *http.Request, token string) bool {
	return security.TokenOK(r.Header.Get("Authorization"), "Bearer "+token)
}
func proxy(target *url.URL, token string) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: httpx.Transport(), FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.SetXForwarded()
			p.Out.Header.Del(tunnelTokenHeader)
			p.Out.Header.Del(targetHeader)
			p.Out.Header.Del(originHostHeader)
			p.Out.Header.Del(ipPortHeader)
			if token != "" {
				p.Out.Header.Set(tunnelTokenHeader, token)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			slog.Warn("upstream unavailable", "error", err)
			httpx.Reply(w, http.StatusBadGateway, map[string]string{"error": "upstream unavailable"})
		},
	}
}

func splitService(path, prefix string) (name, rest string, ok bool) {
	if !strings.HasPrefix(path, prefix) {
		return "", "", false
	}
	name, rest, _ = strings.Cut(strings.TrimPrefix(path, prefix), "/")
	if !namePattern.MatchString(name) {
		return "", "", false
	}
	return name, "/" + rest, true
}

func serve(ctx context.Context, servers ...*http.Server) error {
	listeners := make([]net.Listener, 0, len(servers))
	for _, s := range servers {
		l, err := net.Listen("tcp", s.Addr)
		if err != nil {
			for _, prior := range listeners {
				_ = prior.Close()
			}
			return err
		}
		listeners = append(listeners, l)
	}
	errs := make(chan error, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func(s *http.Server, l net.Listener) { defer wg.Done(); errs <- s.Serve(l) }(s, listeners[i])
	}
	var result error
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			result = err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var stops sync.WaitGroup
	for _, s := range servers {
		stops.Add(1)
		go func(s *http.Server) {
			defer stops.Done()
			if s.Shutdown(shutdown) != nil {
				_ = s.Close()
			}
		}(s)
	}
	stops.Wait()
	wg.Wait()
	return result
}
