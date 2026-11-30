package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"stunturn/internal/transport/frame"
	"testing"
	"time"
)

// A stalled publication for a new local declaration must not withdraw an
// already-authorized TAP or block its bounded kernel lease renewal.
func TestFramePublicationDoesNotBlockExistingDomain(t *testing.T) {
	s, b, configs := frameFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.frames.configs = []frameConfig{configs[1]}
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	request, _, err := m.frameRequest(configs[1])
	if err != nil {
		t.Fatal(err)
	}
	stalled := make(chan struct{}, 1)
	release := make(chan struct{})
	controller := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case stalled <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		http.Error(w, "no quorum", 503)
	}))
	defer controller.Close()
	defer close(release)
	sum := sha256.Sum256(controller.Certificate().Raw)
	m.identity.GatewayURL = controller.URL
	m.identity.Pin = hex.EncodeToString(sum[:])
	dir, err := os.MkdirTemp("", "frame-runtime-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	m.config.NetworkSocket = filepath.Join(dir, "helper")
	listener, err := net.Listen("unix", m.config.NetworkSocket)
	if err != nil {
		t.Fatal(err)
	}
	leases := make(chan network.GuardLease, 16)
	status := network.Status{Owner: request.Owner, AppliedRevision: request.Revision, Transaction: "existing", Phase: "confirmed", Owned: request.Resources}
	helper := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			json.NewEncoder(w).Encode(map[string]any{"transactions": []network.Status{status}})
		case "/lease":
			var v network.GuardLease
			if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
				t.Error(err)
			}
			leases <- v
			w.Write([]byte(`{}`))
		case "/recover":
			w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected helper mutation: %s", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	})}
	go helper.Serve(listener)
	defer helper.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host, device := net.Pipe()
	defer host.Close()
	sw, err := frame.NewSwitch(ctx, testFrameEndpoint{device}, []frame.MAC{{2, 0, 0, 0, 0, 2}})
	if err != nil {
		t.Fatal(err)
	}
	defer sw.Close()
	m.frames.switches[configs[1].Ownership.Domain.ID] = sw
	done := make(chan struct{})
	go func() { defer close(done); m.maintainFrames(ctx) }()
	defer func() { cancel(); <-done }()
	select {
	case <-stalled:
	case <-time.After(3 * time.Second):
		t.Fatal("publication did not start")
	}
	for i := 0; i < 2; i++ {
		select {
		case v := <-leases:
			if v.Until.IsZero() || !v.Until.After(time.Now()) || time.Until(v.Until) > network.MaxGuardLease {
				t.Fatal("existing authority not renewed", v)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("publication blocked kernel lease renewal")
		}
	}
	if sw.Err() != nil {
		t.Fatal("publication closed existing domain")
	}
}
