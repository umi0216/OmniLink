package cluster

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// No URLs, headers, keys or peer-supplied response bodies are exposed here.
type TransportDiagnostic struct {
	State      string    `json:"state"`
	Code       string    `json:"code,omitempty"`
	HTTPStatus int       `json:"http_status,omitempty"`
	Updated    time.Time `json:"updated"`
}

func (s *clusterStreams) recordDial(id string, response *http.Response, err error) {
	d := TransportDiagnostic{State: "connecting", Updated: time.Now().UTC()}
	if err != nil {
		d.State = "retrying"
		d.Code = "transport_failed"
		var networkError net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkError) && networkError.Timeout() {
			d.Code = "timeout"
		}
		if response != nil {
			d.Code = "handshake_rejected"
			d.HTTPStatus = response.StatusCode
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.diagnostics == nil {
		s.diagnostics = map[string]TransportDiagnostic{}
	}
	s.diagnostics[id] = d
}
func (s *clusterStreams) diagnosticSnapshot() map[string]TransportDiagnostic {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]TransportDiagnostic{}
	for id, d := range s.diagnostics {
		if sess := s.sessions[id]; sess != nil && !sess.IsClosed() {
			d.State = "connected"
			d.Code = ""
			d.HTTPStatus = 0
		} else if d.State == "connected" {
			d.State = "disconnected"
		}
		out[id] = d
	}
	return out
}
