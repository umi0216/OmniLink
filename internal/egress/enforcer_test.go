package egress

import (
	"context"
	"io"
	"net"
	"net/netip"
	"stunturn/internal/model"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedPolicyEnforcesLiveTCPAndGrantCeiling(t *testing.T) {
	initial := model.Service{Kind: "exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443}}
	var current atomic.Pointer[model.Service]
	current.Store(&initial)
	guard := &Enforcer{Budget: NewBudget(), Current: func() ([]model.Service, error) { return []model.Service{*current.Load(), initial}, nil }}
	expanded := initial
	expanded.Ports = []uint16{80, 443}
	current.Store(&expanded)
	if guard.Check("tcp", "8.8.8.8:80", netip.Addr{}) == nil {
		t.Fatal("local service expanded authority ceiling")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var backend net.Conn
	dial := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		backend = b
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}
	c, err := guard.Dial(ctx, "tcp", "8.8.8.8:443", net.DefaultResolver, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer backend.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte("ok"))
	b := make([]byte, 2)
	if _, err = io.ReadFull(c, b); err != nil || string(b) != "ok" {
		t.Fatal(err, string(b))
	}
	revoked := initial
	revoked.Enabled = false
	current.Store(&revoked)
	if n, err := c.Write([]byte("denied")); err == nil || n != 0 {
		t.Fatal("live stream bypassed revocation")
	}
}
func TestPolicyRecheckedAfterDialAndResolution(t *testing.T) {
	initial := model.Service{Kind: "exit", Enabled: true, Hosts: []string{"example.com"}, Ports: []uint16{443}}
	var current atomic.Pointer[model.Service]
	current.Store(&initial)
	guard := &Enforcer{Budget: NewBudget(), Current: func() ([]model.Service, error) { return []model.Service{*current.Load()}, nil }}
	resolver := &fixedExitResolver{ips: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	var peer net.Conn
	dial := func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		peer = b
		revoked := initial
		revoked.Enabled = false
		current.Store(&revoked)
		return a, nil
	}
	if c, err := guard.Dial(context.Background(), "tcp", "example.com:443", resolver, dial); err == nil {
		c.Close()
		t.Fatal("revoked during dial accepted")
	}
	defer peer.Close()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("rejected socket not closed", err)
	}
}

func TestNegotiatedFlowScopeCannotExpandServiceCapabilities(t *testing.T) {
	service := model.Service{Kind: "network-exit", Enabled: true, Hosts: []string{"*"}, Ports: []uint16{443, 53}}
	e := StaticPolicy(service)
	e.Scope = &FlowScope{Networks: []string{"tcp"}, Families: []string{"ipv4"}, DomainTarget: false}
	for _, v := range []struct{ network, address string }{
		{"udp", "8.8.8.8:53"},
		{"tcp", "[2606:4700:4700::1111]:443"},
		{"tcp", "example.com:443"},
		{"tcp", "127.0.0.1:443"},
	} {
		if err := e.Check(v.network, v.address, netip.Addr{}); err == nil {
			t.Fatal("negotiation ceiling bypassed", v)
		}
	}
	if err := e.Check("tcp", "8.8.8.8:443", netip.Addr{}); err != nil {
		t.Fatal(err)
	}
}
