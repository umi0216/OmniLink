package app

import (
	"encoding/json"
	"net"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"testing"
	"time"
)

func TestBindingUIOptionsAndPreviewDoNotGrantOrListen(t *testing.T) {
	m := managerFixture(t)
	s, b := resourceFixture(t)
	m.mu.Lock()
	m.identity.NodeID = b.Consumer
	m.mu.Unlock()
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	auth := clientLogin(t, m)
	r := call(m.Handler(), "GET", "/api/bindings/options", nil, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var offers struct {
		Valid  bool
		Offers []bindingOffer
	}
	if err := json.Unmarshal(r.Body.Bytes(), &offers); err != nil {
		t.Fatal(err)
	}
	if !offers.Valid || len(offers.Offers) != 1 {
		t.Fatal("missing authorized offer")
	}
	supported := map[string]bool{}
	for _, c := range offers.Offers[0].Choices {
		supported[c.ID] = c.Supported
	}
	if !supported["http"] || !supported["socks5"] || supported["packet-tcp"] || supported["packet-udp"] {
		t.Fatal("capability mismatch", supported)
	}

	testGrantSources(s, &s.Grants[0], "10.40.0.0/24")
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	r = call(m.Handler(), "GET", "/api/bindings/options", nil, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if err := json.Unmarshal(r.Body.Bytes(), &offers); err != nil {
		t.Fatal(err)
	}
	for _, choice := range offers.Offers[0].Choices {
		supported[choice.ID] = choice.Supported
	}
	if !supported["packet-tcp"] || supported["packet-udp"] {
		t.Fatal("source authorization or executor capability ignored", supported)
	}
	if supported["packet-dual-tcp"] || supported["packet-ipv6-tcp"] {
		t.Fatal("IPv4-only source authorization offered incomplete IPv6 access", supported)
	}
	b.Access.Listen = accessTestAddress(t)
	before := model.Digest(m.bindings.disk)
	r = call(m.Handler(), "POST", "/api/bindings/plan", bindingRequest{Binding: b}, auth)
	if r.Code != 200 || model.Digest(m.bindings.disk) != before || len(s.Grants) != 1 {
		t.Fatal("preview changed authority or bindings", r.Body.String())
	}
	l, err := net.Listen("tcp", b.Access.Listen)
	if err != nil {
		t.Fatal("preview started listener", err)
	}
	l.Close()
	b.Access.Networks = []string{"udp"}
	if call(m.Handler(), "POST", "/api/bindings/plan", bindingRequest{Binding: b}, auth).Code != 409 {
		t.Fatal("preview expanded grant")
	}
	if call(m.Handler(), "POST", "/api/bindings/plan", bindingRequest{Binding: b}, nil).Code != 401 {
		t.Fatal("anonymous planning")
	}
	m.acceptResourceView(s, time.Now().Add(-time.Second))
	if call(m.Handler(), "POST", "/api/bindings/plan", bindingRequest{Binding: b}, auth).Code != 409 {
		t.Fatal("expired grant planned")
	}
}

func TestFrameBindingChoicesAndManagedLifecycle(t *testing.T) {
	s, b, configs := frameFixture(t)
	choices := bindingChoices(s, s.Grants[0], "consumer")
	if len(choices) != 1 || choices[0].Access.Mode != "frame" || !choices[0].Supported {
		t.Fatalf("unexpected Frame choices: %+v", choices)
	}
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	m.frames.configs = []frameConfig{configs[1]}
	if err := m.frameBindings(m.frames.snapshot()); err != nil {
		t.Fatal(err)
	}
	auth := clientLogin(t, m)
	old := m.bindings.disk.Bindings[0]
	before := model.Digest(m.bindings.disk)
	for _, method := range []string{"PUT", "DELETE"} {
		r := call(m.Handler(), method, "/api/bindings/"+old.Ref.ID, bindingRequest{ID: security.RandomID(), Expected: old.Ref.Revision, Binding: b}, auth)
		if r.Code != 409 || model.Digest(m.bindings.disk) != before {
			t.Fatal("managed binding mutated", method, r.Code, r.Body.String())
		}
	}
	read := m.bindingRead("consumer", time.Now())
	if ids := read["managed_by_frame"].([]string); len(ids) != 1 || ids[0] != old.Ref.ID {
		t.Fatal("missing Frame manager ownership")
	}
	if ids := read["managed_by_mesh"].([]string); len(ids) != 0 {
		t.Fatal("Frame classified as Packet Mesh")
	}
}
