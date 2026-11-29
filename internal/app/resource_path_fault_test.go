package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

// The gate affects only this fixture's peer signaling/HTTPS relay. Enrollment,
// policy polling, the process and the operating system network remain intact.
type pathFaultFixture struct {
	gateway          *Gateway
	source, consumer *ClientManager
	ctx              context.Context
	admin, local     map[string]string
	grant            model.AccessGrant
	blocked          atomic.Bool
	attempts         atomic.Int32
	dials            atomic.Int32
}

func newPathFaultFixture(t *testing.T, connectivityEnabled bool) *pathFaultFixture {
	t.Helper()
	g, server := enrollmentFixture(t)
	g.config.ResourceContracts = true
	g.config.Connectivity.Enabled = connectivityEnabled
	ctx, cancel := context.WithCancel(context.Background())
	f := &pathFaultFixture{gateway: g, source: managerFixture(t), consumer: managerFixture(t), ctx: ctx}
	handler := server.Config.Handler
	// Installed before the first client request; never mutate the server handler later.
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/node-api/peer/") {
			f.attempts.Add(1)
			if f.blocked.Load() {
				http.Error(w, "test relay unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		handler.ServeHTTP(w, r)
	})
	t.Cleanup(cancel)
	f.source.exitDial = func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "8.8.8.8:443" {
			return nil, errors.New("unexpected destination")
		}
		f.dials.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			stop := context.AfterFunc(f.ctx, func() { b.Close() })
			defer stop()
			io.Copy(b, b)
		}()
		return a, nil
	}
	for _, m := range []*ClientManager{f.source, f.consumer} {
		if r := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": server.URL, "name": "path-fault", "code": mintInvite(t, g)}, clientLogin(t, m)); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		child, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { m.maintain(child); close(done) }()
		t.Cleanup(func() {
			stop()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("path-fault node did not stop")
			}
		})
	}
	c, csrf := login(t, g)
	f.admin = map[string]string{"Cookie": c, "X-CSRF-Token": csrf}
	f.local = clientLogin(t, f.consumer)
	r := call(f.source.Handler(), "POST", "/api/services", model.Service{Name: "path-fault", Kind: "network-exit", Hosts: []string{"*"}, Ports: []uint16{443}, Enabled: true}, clientLogin(t, f.source))
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	service := f.source.peering.report().Services[0]
	activateTestResources(t, g, f.admin, "fault-network")
	ref := publishTestResource(t, f.source, service.ID)
	f.grant = grantTestResource(t, g, f.admin, ref, f.consumer.snapshot().NodeID)
	waitFor(t, func() bool {
		f.consumer.bindings.mu.Lock()
		defer f.consumer.bindings.mu.Unlock()
		return f.consumer.bindings.view != nil && len(f.consumer.bindings.view.Grants) == 1
	})
	return f
}
func (f *pathFaultFixture) bind(t *testing.T, mode string, packet bool) model.AccessBinding {
	t.Helper()
	spec := model.AccessSpec{Mode: "proxy", Protocol: "http", Listen: accessTestAddress(t), Networks: []string{"tcp"}, Families: []string{"ipv4"}}
	if packet {
		spec.Mode = "packet-listener"
		spec.Protocol = "ipv4"
		spec.Networks = []string{"tcp", "udp"}
		spec.Adapters = []string{"ipv4-packet-over-stream-v2"}
	}
	req := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Name: "path-fault", Grant: f.grant.Ref, Access: spec, Profile: "omnilink-wireguard-v1", PathPolicy: mode, Enabled: true}}
	r := call(f.consumer.Handler(), "POST", "/api/bindings", req, f.local)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var b model.AccessBinding
	if err := json.Unmarshal(r.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}
func (f *pathFaultFixture) status(b model.AccessBinding) (bindingDiagnostic, PeerStatus) {
	s := f.consumer.bindingRead(f.consumer.snapshot().NodeID, time.Now())
	return s["diagnostics"].(map[string]bindingDiagnostic)[b.Ref.ID], s["statuses"].(map[string]PeerStatus)[b.Ref.ID]
}
func faultEventually(t *testing.T, limit time.Duration, fn func() bool) {
	t.Helper()
	end := time.Now().Add(limit)
	for time.Now().Before(end) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("fault recovery deadline exceeded")
}
func (f *pathFaultFixture) ready(t *testing.T, bindings ...model.AccessBinding) {
	t.Helper()
	faultEventually(t, 35*time.Second, func() bool {
		for _, b := range bindings {
			d, _ := f.status(b)
			if d.Code != "ready" {
				return false
			}
		}
		return true
	})
}
func (f *pathFaultFixture) cut() {
	f.blocked.Store(true)
	f.gateway.peering.mu.Lock()
	defer f.gateway.peering.mu.Unlock()
	for _, p := range f.gateway.peering.pairs {
		p.close()
	}
}
func faultPacketEcho(t *testing.T, ctx context.Context, b model.AccessBinding, message string) {
	t.Helper()
	network := accessTestPackets(t, ctx, b.Access.Listen)
	target := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), Port: 443}
	dial, done := context.WithTimeout(ctx, 8*time.Second)
	defer done()
	c, err := gonet.DialContextTCP(dial, network, target, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	accessTestEcho(t, c, message)
}

func TestPublishedBindingsRecoverAfterHTTPSRelayFailure(t *testing.T) {
	f := newPathFaultFixture(t, false)
	proxy, packet := f.bind(t, "auto", false), f.bind(t, "auto", true)
	f.ready(t, proxy, packet)
	_, before := f.status(proxy)
	if before.Path == nil || before.Path.Carrier != "HTTPS" || before.Path.Security != "WireGuard" {
		t.Fatal("test did not use encrypted relay", before)
	}
	old := accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	defer old.Close()
	accessTestEcho(t, old, "before failure")
	faultPacketEcho(t, f.ctx, packet, "packet before failure")
	authority := model.Digest(f.gateway.store.snapshot().Resources)
	disk := model.Digest(f.consumer.bindings.disk)
	for cycle := 0; cycle < 3; cycle++ {
		attempts := f.attempts.Load()
		f.cut()
		faultEventually(t, 8*time.Second, func() bool { d, _ := f.status(proxy); return d.Code != "ready" })
		// Keep the outage through at least one real retry; do not infer recovery from a saved binding.
		faultEventually(t, 8*time.Second, func() bool { return f.attempts.Load() > attempts+1 })
		for _, b := range []model.AccessBinding{proxy, packet} {
			d, _ := f.status(b)
			if d.Code == "ready" {
				t.Fatal("dead relay still ready", d)
			}
			c, err := net.DialTimeout("tcp", b.Access.Listen, time.Second)
			if err == nil {
				c.Close()
				t.Fatal("dead relay left listener active")
			}
		}
		f.blocked.Store(false)
		f.ready(t, proxy, packet)
		_, after := f.status(proxy)
		if after.Path == nil || after.Path.ID == before.Path.ID || after.Path.Carrier != "HTTPS" {
			t.Fatal("path not rebuilt", after)
		}
		fresh := accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
		accessTestEcho(t, fresh, "after failure")
		fresh.Close()
		faultPacketEcho(t, f.ctx, packet, "packet after failure")
		before = after
	}
	old.SetReadDeadline(time.Now().Add(time.Second))
	_, err := old.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("old stream survived destroyed relay")
	}
	if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("old stream was not actively closed")
	}
	if authority != model.Digest(f.gateway.store.snapshot().Resources) || disk != model.Digest(f.consumer.bindings.disk) {
		t.Fatal("recovery changed authority or binding identity")
	}
	// Restoring the path must not resurrect a revoked grant.
	f.cut()
	r := call(f.gateway.ConsoleHandler(), "DELETE", "/api/resources/grants/"+f.grant.Ref.ID, nil, f.admin)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	faultEventually(t, 8*time.Second, func() bool { d, _ := f.status(proxy); return d.Code == "grant_revoked" })
	dials := f.dials.Load()
	f.blocked.Store(false)
	for i := 0; i < 8; i++ {
		for _, b := range []model.AccessBinding{proxy, packet} {
			c, err := net.DialTimeout("tcp", b.Access.Listen, time.Second)
			if err == nil {
				c.Close()
				t.Fatal("revoked binding reopened after restore")
			}
		}
		time.Sleep(time.Second)
	}
	if f.dials.Load() != dials {
		t.Fatal("revoked path accessed target")
	}
}

func TestPublishedBindingsForcedTURNNeverFallbackWithoutRelay(t *testing.T) {
	f := newPathFaultFixture(t, true) // No TURN URLs: each requested relay is unavailable.
	modes := []string{"turn-udp", "turn-tcp", "turn-tls"}
	bindings := []model.AccessBinding{}
	for _, mode := range modes {
		bindings = append(bindings, f.bind(t, mode, false))
	}
	faultEventually(t, 35*time.Second, func() bool {
		for _, b := range bindings {
			d, _ := f.status(b)
			if d.Code != "retrying" && d.Code != "connecting" {
				return false
			}
		}
		return f.attempts.Load() >= 6
	})
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		for _, b := range bindings {
			d, s := f.status(b)
			if d.Code == "ready" || s.Path != nil {
				t.Fatal("forced relay silently fell back", b.PathPolicy, d, s)
			}
			c, err := net.DialTimeout("tcp", b.Access.Listen, time.Second)
			if err == nil {
				c.Close()
				t.Fatal("forced relay opened local entry")
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if f.dials.Load() != 0 {
		t.Fatal("unavailable forced path reached target")
	}
}
