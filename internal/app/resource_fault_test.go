package app

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"stunturn/internal/model"
	"testing"
	"time"
)

func TestNegotiatedResourceSurvivesControlFaultUntilLeaseExpiry(t *testing.T) {
	testResourceControlFault(t, false, false)
}
func TestAccessBindingSurvivesControlFaultUntilLeaseExpiry(t *testing.T) {
	testResourceControlFault(t, true, false)
}
func TestPublishedGrantNewLocalBindingWithoutQuorum(t *testing.T) {
	testResourceControlFault(t, true, true)
}
func testResourceControlFault(t *testing.T, explicitAccess, persisted bool) {
	ctx, gs, servers, stop := replicatedCoordinators(t)
	for _, g := range gs {
		g.config.ResourceContracts = true
	}
	// Keep the business relay on a, while all three nodes still vote. Closing
	// a node also closes its base transport; it must not be the tested relay.
	// Otherwise this would inject a data-path failure, not just majority loss.
	peers := gs[0].plane.peers()
	if err := gs[0].store.update(func(d *DiskState) error {
		d.ControlPeers = append(d.ControlPeers[:0:0], peers...)
		for i := range d.ControlPeers {
			if d.ControlPeers[i].ID != "a" {
				d.ControlPeers[i].Roles = []string{"controller"}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	clients := []*ClientManager{managerFixture(t), managerFixture(t)}
	for _, m := range clients {
		m.config.CoordinatorConnections = 1
		rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[0].URL, "name": "resource-fault", "code": mintInvite(t, gs[0])}, clientLogin(t, m))
		if rec.Code != 200 {
			t.Fatal(rec.Body.String())
		}
		go m.maintain(ctx)
	}
	source, dest := clients[0], clients[1]
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				cancel := context.AfterFunc(ctx, func() { c.Close() })
				defer cancel()
				io.Copy(c, c)
			}()
		}
	}()
	declaration := TCPService{Name: "resource", Target: backend.Addr().String(), Enabled: true}
	if explicitAccess {
		declaration = TCPService{Name: "resource", Kind: "exit", Hosts: []string{"*"}, Ports: []uint16{443}, Enabled: true}
		source.exitDial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, backend.Addr().String())
		}
	}
	rec := call(source.Handler(), "POST", "/api/services", declaration, clientLogin(t, source))
	if rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	service := source.peering.report().Services[0]
	waitFor(t, func() bool {
		gs[0].peering.mu.Lock()
		defer gs[0].peering.mu.Unlock()
		return len(gs[0].peering.catalog[source.snapshot().NodeID].Services) > 0 && hasFeature(gs[0].peering.catalog[dest.snapshot().NodeID], accessFeature)
	})
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.Addr().String()
	reserved.Close()
	rule := PeerRule{Name: "resource-fault", Provider: source.snapshot().NodeID, Consumer: dest.snapshot().NodeID, Service: service.ID, Listen: address, Mode: "https", Enabled: true}
	if explicitAccess {
		rule.Access = &model.AccessSpec{Mode: "proxy", Protocol: "http", Listen: address, Networks: []string{"tcp"}, Families: []string{"ipv4"}}
	}
	admin, csrf := login(t, gs[0])
	auth := map[string]string{"Cookie": admin, "X-CSRF-Token": csrf}
	var grant model.AccessGrant
	if persisted {
		activateTestResources(t, gs[0], auth, "authority-fault-network")
		ref := publishTestResource(t, source, service.ID)
		grant = grantTestResource(t, gs[0], auth, ref, dest.snapshot().NodeID)
		waitFor(t, func() bool {
			dest.bindings.mu.Lock()
			defer dest.bindings.mu.Unlock()
			return dest.bindings.view != nil && len(dest.bindings.view.Grants) == 1
		})
		binding := bindTestResource(t, dest, clientLogin(t, dest), grant, *rule.Access)
		rule, err = resourceRule(gs[0].store.snapshot().Resources, binding)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		rec = call(gs[0].ConsoleHandler(), "POST", "/api/peers", rule, auth)
		if rec.Code != 200 {
			t.Fatal(rec.Body.String())
		}
		if err = json.Unmarshal(rec.Body.Bytes(), &rule); err != nil {
			t.Fatal(err)
		}
	}
	if rule.Execution == nil || rule.ServicePolicy == nil {
		t.Fatal("new resource protections absent")
	}
	deadline := time.Now().Add(30 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		for _, s := range dest.peering.report().Statuses {
			if s.Rule == rule.ID && s.State == "ready" && s.Negotiated {
				ready = true
			}
		}
		if ready {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatal("negotiated resource not ready", dest.peering.report().Statuses)
	}
	open := func() net.Conn {
		if explicitAccess {
			return accessTestProxy(t, address, "8.8.8.8:443")
		}
		c, e := net.DialTimeout("tcp", address, 2*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	echo := func(c net.Conn) {
		t.Helper()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, e := c.Write([]byte("live")); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 4)
		if _, e := io.ReadFull(c, b); e != nil || string(b) != "live" {
			t.Fatal("resource interrupted", string(b), e)
		}
	}
	c := open()
	defer c.Close()
	echo(c)
	if err := gs[0].plane.transfer(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	echo(c)
	waitFor(t, func() bool {
		return gs[0].plane.until().After(time.Now().Add(25*time.Second)) && gs[1].plane.until().After(time.Now().Add(25*time.Second))
	})
	stop(1)
	stop(2)
	until := time.Now().Add(8 * time.Second)
	for gs[0].cluster.Quorum() == nil && time.Now().Before(until) {
		time.Sleep(25 * time.Millisecond)
	}
	if err := gs[0].store.update(func(*DiskState) error { return nil }); err == nil {
		t.Fatal("minority authority write succeeded")
	}
	if persisted {
		before := model.Digest(gs[0].store.snapshot().Resources)
		spec := *rule.Access
		spec.Listen = accessTestAddress(t)
		binding := bindTestResource(t, dest, clientLogin(t, dest), grant, spec)
		derived, e := resourceRule(gs[0].store.snapshot().Resources, binding)
		if e != nil {
			t.Fatal(e)
		}
		waitFor(t, func() bool {
			for _, s := range dest.peering.report().Statuses {
				if s.Rule == derived.ID && s.State == "ready" {
					return true
				}
			}
			return false
		})
		fresh := accessTestProxy(t, spec.Listen, "8.8.8.8:443")
		echo(fresh)
		fresh.Close()
		if model.Digest(gs[0].store.snapshot().Resources) != before {
			t.Fatal("online binding changed authority during quorum loss")
		}
	}
	echo(c)
	other := open()
	echo(other)
	other.Close()
	// No observer traffic is allowed to renew this grant after majority loss.
	until = time.Now().Add(40 * time.Second)
	for time.Now().Before(until) {
		source.peering.mu.Lock()
		lease := source.peering.leases[rule.ID]
		valid := lease != nil && lease.Valid(time.Now())
		source.peering.mu.Unlock()
		if !valid {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	source.peering.mu.Lock()
	lease := source.peering.leases[rule.ID]
	valid := lease != nil && lease.Valid(time.Now())
	source.peering.mu.Unlock()
	if valid {
		t.Fatal("authorization extended without quorum")
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expired grant still connected")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("expired grant not actively closed")
	}
}
