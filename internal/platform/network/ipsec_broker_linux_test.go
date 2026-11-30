//go:build linux

package network

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIPsecUnsupportedBrokerStillServesStatus(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root broker acceptance")
	}
	t.Setenv("PATH", t.TempDir()) // No worker dependencies; status must remain usable.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(t.TempDir(), "private", "broker.sock")
	done := make(chan error, 1)
	go func() { done <- RunIPsecManager(ctx, IPsecManagerConfig{Socket: socket}) }()
	defer func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(5 * time.Second):
			t.Error("broker shutdown blocked")
		}
	}()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, e := client.Get("http://localhost/status")
		if e == nil {
			var state struct {
				Available bool `json:"available"`
				Version   int  `json:"version"`
			}
			e = json.NewDecoder(response.Body).Decode(&state)
			response.Body.Close()
			if e != nil || response.StatusCode != 200 || state.Available || state.Version != 1 {
				t.Fatalf("unsupported status: %+v %v", state, e)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(e)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
