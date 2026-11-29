package app

import (
	"context"
	"net"
	"testing"
	"time"

	"stunturn/internal/egress"
)

func TestExitWireRefusalAndDisabledCapability(t *testing.T) {
	m := managerFixture(t)
	service := TCPService{ID: "exit", Kind: "exit", Name: "exit", Hosts: []string{"*"}, Ports: []uint16{80}, Enabled: true}
	m.peering.services = []TCPService{service}
	a, b := net.Pipe()
	defer a.Close()
	go func() {
		defer b.Close()
		m.serveExit(context.Background(), b, PeerRule{ID: "test", Service: "exit", Protocol: "http"})
	}()
	if _, err := egress.Request(context.Background(), a, "127.0.0.1:80"); err == nil {
		t.Fatal("exit reached loopback")
	}
	m.config.Capabilities = &NodeCapabilities{Services: true}
	if len(m.peerReport().Services) != 0 {
		t.Fatal("disabled exit still advertised")
	}
	if err := RunNode(context.Background(), NodeConfig{SchemaVersion: 2}); err == nil {
		t.Fatal("future schema accepted")
	}
}

func TestExitGrantRequiresDistinctProtocolAndCapabilities(t *testing.T) {
	g, _ := enrollmentFixture(t)
	g.store.update(func(d *DiskState) error {
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "provider"}, EnrolledNode{ID: "consumer"})
		return nil
	})
	exit := TCPService{ID: "out", Kind: "exit", Name: "test", Hosts: []string{"example.com"}, Ports: []uint16{443}, Enabled: true}
	g.peering.catalog["provider"] = peerReport{Services: []TCPService{exit}, Features: []string{"application-exit-v1"}}
	g.peering.seen["provider"] = time.Now()
	rule := PeerRule{Name: "exit", Provider: "provider", Consumer: "consumer", Service: "out", Listen: "127.0.0.1:18080", Mode: "https", Protocol: "http", Enabled: true}
	cookie, csrf := login(t, g)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	if r := call(g.ConsoleHandler(), "POST", "/api/peers", rule, headers); r.Code != 409 {
		t.Fatal("old consumer admitted", r.Code)
	}
	g.peering.catalog["consumer"] = peerReport{Features: []string{"application-exit-v1"}}
	rule.Protocol = ""
	if r := call(g.ConsoleHandler(), "POST", "/api/peers", rule, headers); r.Code != 409 {
		t.Fatal("exit misused as fixed service", r.Code)
	}
	rule.Protocol = "http"
	if r := call(g.ConsoleHandler(), "POST", "/api/peers", rule, headers); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	g.peering.catalog["provider"] = peerReport{Services: []TCPService{{ID: "out", Name: "fixed", Target: "127.0.0.1:80", Enabled: true}}, Features: []string{"application-exit-v1"}}
	if g.exported(rule) {
		t.Fatal("fixed service accepted dynamic targets")
	}
}
