package httpx

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"stunturn/internal/transport/socketx"
	"time"
)

func Reply(w http.ResponseWriter, status int, data any) {
	// JSON control responses are bounded operations. Do not put a server-wide
	// deadline on file transfers, proxies or upgraded business connections.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func Decode(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeWithin(w, r, dst, 15*time.Second)
}

func decodeWithin(w http.ResponseWriter, r *http.Request, dst any, limit time.Duration) error {
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(limit))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("请求格式无效")
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("请求格式无效")
	}
	_ = controller.SetReadDeadline(time.Time{})
	return nil
}

func Error(w http.ResponseWriter, status int, err error) {
	Reply(w, status, map[string]string{"error": err.Error()})
}

func Transport() *http.Transport {
	// Never inherit HTTP_PROXY for traffic inside the WireGuard tunnel.
	return &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns: 128, MaxIdleConnsPerHost: 32, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 30 * time.Second, ForceAttemptHTTP2: true}
}

// ControlTransport prefers a conservative TCP segment size on platforms that
// support it. A successful small health request does not prove that a mobile or
// nested-tunnel path can carry a full control snapshot. This changes only these
// sockets; business transports and host MTU/routing/firewalls remain independent.
func ControlTransport() *http.Transport {
	t := Transport()
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	socketx.BoundTCPSegments(d)
	t.DialContext = d.DialContext
	return t
}

func Server(addr string, handler http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
}
