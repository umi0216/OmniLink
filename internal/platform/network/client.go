package network

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"
)

// Forward reaches a configured local Unix socket only. It never accepts a URL
// from the browser and never inherits HTTP_PROXY or follows redirects.
func Forward(ctx context.Context, socket, method, action string, body io.Reader) (int, []byte, error) {
	if !filepath.IsAbs(socket) {
		return 0, nil, errors.New("network helper socket is not configured")
	}
	allowed := method == "GET" && (action == "status" || action == "firewall" || action == "server-firewall") || method == "POST" && (action == "select" || action == "lease" || action == "plan" || action == "apply" || action == "confirm" || action == "recover" || action == "server-firewall/plan" || action == "server-firewall/apply" || action == "server-firewall/confirm" || action == "server-firewall/rollback" || action == "server-firewall/restore")
	if !allowed {
		return 0, nil, errors.New("unsupported network action")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, method, "http://network-helper/"+action, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err == nil && len(data) > 4<<20 {
		err = errors.New("network helper response exceeds limit")
	}
	return resp.StatusCode, data, err
}
