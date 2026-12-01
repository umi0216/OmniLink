package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/operations"
	"stunturn/internal/security"
)

type Agent struct {
	targetAllowed func(string) bool
	managed       http.Handler
	operations    *operations.Node
	config        AgentConfig
	client        *http.Client
}

func NewAgent(c AgentConfig) (*Agent, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	ops, err := operations.New(c.Operations)
	if err != nil {
		return nil, err
	}
	return &Agent{operations: ops, config: c, client: &http.Client{Transport: httpx.Transport(), Timeout: 5 * time.Second}}, nil
}
func (a *Agent) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !security.TokenOK(r.Header.Get(tunnelTokenHeader), a.config.Token) {
			httpx.Reply(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if r.Method == "GET" && r.URL.Path == "/healthz" {
			httpx.Reply(w, 200, map[string]string{"status": "ok", "node_id": a.config.NodeID})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/managed/") && a.managed != nil {
			a.managed.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/operations/") {
			a.operations.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/forward/") {
			http.NotFound(w, r)
			return
		}
		target, err := backendTarget(r.Header.Get(targetHeader))
		if err != nil {
			httpx.Reply(w, 400, map[string]string{"error": "invalid target"})
			return
		}
		port := target.Port()
		if port == "" {
			port = "80"
			if target.Scheme == "https" {
				port = "443"
			}
		}
		if a.targetAllowed != nil && !a.targetAllowed(net.JoinHostPort(target.Hostname(), port)) {
			httpx.Reply(w, 403, map[string]string{"error": "private binding cannot be published"})
			return
		}
		host := r.Header.Get(originHostHeader)
		p := proxy(target, "")
		p.Transport = a.client.Transport
		base := p.Rewrite
		p.Rewrite = func(pr *httputil.ProxyRequest) {
			base(pr)
			if host != "" {
				pr.Out.Host = host
			}
			// Only authenticated Gateway requests reach this point.
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v := pr.In.Header.Get(h); v != "" {
					pr.Out.Header.Set(h, v)
				}
			}
		}
		req := r.Clone(r.Context())
		u := *r.URL
		req.URL = &u
		req.URL.Path = strings.TrimPrefix(r.URL.Path, "/forward")
		if r.URL.RawPath != "" {
			req.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, "/forward")
		}
		p.ServeHTTP(w, req)
	})
}
func (a *Agent) register(ctx context.Context, gateway GatewayEndpoint) error {
	payload, _ := json.Marshal(Registration{NodeID: a.config.NodeID, Name: a.config.NodeName})
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(gateway.URL, "/")+"/v1/register", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.config.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("registration rejected: HTTP %d", resp.StatusCode)
	}
	var ack struct {
		LeaseSeconds int `json:"lease_seconds"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ack); err != nil {
		return err
	}
	if ack.LeaseSeconds <= a.config.HeartbeatSeconds+5 {
		return fmt.Errorf("lease %ds too short for heartbeat %ds", ack.LeaseSeconds, a.config.HeartbeatSeconds)
	}
	return nil
}
func (a *Agent) maintain(ctx context.Context, gateway GatewayEndpoint) {
	connected := false
	for {
		err := a.register(ctx, gateway)
		if ctx.Err() != nil {
			return
		}
		wait := time.Duration(a.config.HeartbeatSeconds) * time.Second
		if err != nil {
			slog.Warn("gateway registration failed", "gateway", gateway.URL, "error", err)
			connected = false
			wait = 3 * time.Second
		} else if !connected {
			slog.Info("gateway registered", "gateway", gateway.URL)
			connected = true
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func RunAgent(ctx context.Context, c AgentConfig) error {
	a, err := NewAgent(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, g := range c.Gateways {
		go a.maintain(ctx, g)
	}
	slog.Info("agent starting", "node_id", c.NodeID, "listen", c.Listen)
	return serve(ctx, httpx.Server(c.Listen, a.Handler()))
}
