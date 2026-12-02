package app

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
)

func TestDatagramPortControlFaultAndLeaseExpiry(t *testing.T) {
	ctx, gs, servers, stop := replicatedCoordinators(t)
	for _, g := range gs {
		g.config.ResourceContracts = true
	}
	peers := gs[0].plane.peers()
	if e := gs[0].store.update(func(d *DiskState) error {
		d.ControlPeers = append(d.ControlPeers[:0:0], peers...)
		for i := range d.ControlPeers {
			if d.ControlPeers[i].ID != "a" {
				d.ControlPeers[i].Roles = []string{"controller"}
			}
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	source, consumer := managerFixture(t), managerFixture(t)
	for _, m := range []*ClientManager{source, consumer} {
		m.config.CoordinatorConnections = 1
		if r := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[0].URL, "name": "datagram-fault", "code": mintInvite(t, gs[0])}, clientLogin(t, m)); r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		child, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); m.maintain(child) }()
		t.Cleanup(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("node shutdown timeout")
			}
		})
	}
	backend, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, e := backend.ReadFromUDP(buf)
			if e != nil {
				return
			}
			backend.WriteToUDP(buf[:n], a)
		}
	}()
	local := clientLogin(t, source)
	r := call(source.Handler(), "POST", "/api/services", model.Service{Kind: "tcp", Protocol: "udp", Name: "datagram-fault", Target: backend.LocalAddr().String(), Enabled: true}, local)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var created struct{ ID string }
	json.Unmarshal(r.Body.Bytes(), &created)
	cookie, csrf := login(t, gs[0])
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, gs[0], auth, "authority-fault-network")
	if r = call(gs[0].ConsoleHandler(), "POST", "/api/resources/datagrams/activate", map[string]bool{}, auth); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	ref := publishTestResource(t, source, created.ID)
	grant := grantTestResource(t, gs[0], auth, ref, consumer.snapshot().NodeID)
	waitFor(t, func() bool {
		consumer.bindings.mu.Lock()
		defer consumer.bindings.mu.Unlock()
		if consumer.bindings.view == nil {
			return false
		}
		_, ok := consumer.bindings.view.grant(grant.Ref)
		return ok
	})
	spec := model.AccessSpec{Mode: "port", Protocol: "udp", Listen: accessTestAddress(t), Adapters: []string{connectivity.DatagramStreamAdapter}}
	b := bindTestResource(t, consumer, clientLogin(t, consumer), grant, spec)
	waitReady := func(binding model.AccessBinding) {
		t.Helper()
		p, e := resourceRule(gs[0].store.snapshot().Resources, binding)
		if e != nil {
			t.Fatal(e)
		}
		faultEventually(t, 20*time.Second, func() bool {
			for _, s := range consumer.peering.report().Statuses {
				if s.Rule == p.ID && s.State == "ready" {
					return true
				}
			}
			return false
		})
	}
	waitReady(b)
	open := func(address string) net.Conn {
		t.Helper()
		c, e := net.Dial("udp", address)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	echo := func(c net.Conn) {
		t.Helper()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, e := c.Write([]byte("live")); e != nil {
			t.Fatal(e)
		}
		buf := make([]byte, 16)
		n, e := c.Read(buf)
		if e != nil || string(buf[:n]) != "live" {
			t.Fatal("UDP interrupted", e)
		}
	}
	c := open(b.Access.Listen)
	echo(c)
	if e = gs[0].plane.transfer(ctx, "c"); e != nil {
		t.Fatal(e)
	}
	echo(c)
	waitFor(t, func() bool { return gs[0].plane.until().After(time.Now().Add(25 * time.Second)) })
	stop(1)
	stop(2)
	faultEventually(t, 8*time.Second, func() bool { return gs[0].cluster.Quorum() != nil })
	if e = gs[0].store.update(func(*DiskState) error { return nil }); e == nil {
		t.Fatal("minority write accepted")
	}
	before := model.Digest(gs[0].store.snapshot().Resources)
	echo(c)
	echo(open(b.Access.Listen))
	spec.Listen = accessTestAddress(t)
	fresh := bindTestResource(t, consumer, clientLogin(t, consumer), grant, spec)
	waitReady(fresh)
	echo(open(fresh.Access.Listen))
	if model.Digest(gs[0].store.snapshot().Resources) != before {
		t.Fatal("new UDP acquisition changed authority")
	}
	p, e := resourceRule(gs[0].store.snapshot().Resources, b)
	if e != nil {
		t.Fatal(e)
	}
	faultEventually(t, 45*time.Second, func() bool {
		source.peering.mu.Lock()
		defer source.peering.mu.Unlock()
		lease := source.peering.leases[p.ID]
		return lease == nil || !lease.Valid(time.Now())
	})
	c.SetDeadline(time.Now().Add(150 * time.Millisecond))
	c.Write([]byte("expired"))
	if _, e = c.Read(make([]byte, 16)); e == nil {
		t.Fatal("expired UDP authorization forwarded traffic")
	}
}
