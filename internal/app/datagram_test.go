package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

func TestDatagramBindingEndToEndRevocationAndTargetPolicy(t *testing.T) {
	f := newPathFaultFixture(t, false)
	echo, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			echo.WriteToUDP(b[:n], a)
		}
	}()
	f.source.exitDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "udp" || address != "8.8.8.8:443" {
			return nil, errors.New("unexpected target")
		}
		f.dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "udp", echo.LocalAddr().String())
	}
	spec := model.AccessSpec{Mode: "proxy", Protocol: "socks5-udp", Listen: accessTestAddress(t), Networks: []string{"udp"}, Families: []string{"ipv4"}, Adapters: []string{connectivity.DatagramStreamAdapter}}
	req := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Grant: f.grant.Ref, Access: spec, Profile: connectivity.StreamWireGuardProfile, PathPolicy: "https", Enabled: true}}
	response := call(f.consumer.Handler(), "POST", "/api/bindings", req, f.local)
	if response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	var binding model.AccessBinding
	if e = json.Unmarshal(response.Body.Bytes(), &binding); e != nil {
		t.Fatal(e)
	}
	f.ready(t, binding)
	c, e := net.Dial("tcp", binding.Access.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	var greet [2]byte
	if _, e = io.ReadFull(c, greet[:]); e != nil || greet != [2]byte{5, 0} {
		t.Fatal(e)
	}
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var assoc [10]byte
	if _, e = io.ReadFull(c, assoc[:]); e != nil || assoc[1] != 0 || assoc[3] != 1 {
		t.Fatal("UDP association", e, assoc)
	}
	target := &net.UDPAddr{IP: net.IP(assoc[4:8]), Port: int(binary.BigEndian.Uint16(assoc[8:]))}
	u, e := net.DialUDP("udp", nil, target)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	header := []byte{0, 0, 0, 1, 8, 8, 8, 8, 1, 187}
	size := 128
	if os.Getenv("OMNILINK_DATAGRAM_BULK_TEST") == "1" {
		size = 20000
	}
	body := bytes.Repeat([]byte("udp"), size)
	message := append(bytes.Clone(header), body...)
	u.SetDeadline(time.Now().Add(5 * time.Second))
	if written, err := u.Write(message); err != nil || written != len(message) {
		t.Fatal("UDP local write", written, err)
	}
	reply := make([]byte, 65535)
	n, e := u.Read(reply)
	if e != nil || !bytes.Equal(reply[:n], message) {
		t.Fatal("UDP altered", e, n, "dials", f.dials.Load())
	}
	if f.dials.Load() != 1 {
		t.Fatal("missing UDP target dial")
	}
	forged := bytes.Clone(header)
	copy(forged[4:8], []byte{127, 0, 0, 1})
	u.Write(append(forged, 1))
	u.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, e = u.Read(reply); e == nil {
		t.Fatal("private target accepted")
	}
	if f.dials.Load() != 1 {
		t.Fatal("target policy bypassed")
	}
	if r := call(f.gateway.ConsoleHandler(), "DELETE", "/api/resources/grants/"+f.grant.Ref.ID, nil, f.admin); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	waitFor(t, func() bool { _, status := f.status(binding); return status.State != "ready" })
	u.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	u.Write(message)
	if _, e = u.Read(reply); e == nil {
		t.Fatal("revoked UDP still forwarded")
	}
}

func TestDatagramPortPublishesAndIsolatesClients(t *testing.T) {
	f := newPathFaultFixture(t, false)
	if r := call(f.gateway.ConsoleHandler(), "POST", "/api/resources/datagrams/activate", map[string]bool{}, f.admin); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	echo, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, e := echo.ReadFromUDP(buf)
			if e != nil {
				return
			}
			echo.WriteToUDP(buf[:n], from)
		}
	}()
	service := model.Service{Name: "UDP service", Kind: "tcp", Protocol: "udp", Target: echo.LocalAddr().String(), Enabled: true}
	auth := clientLogin(t, f.source)
	r := call(f.source.Handler(), "POST", "/api/services", service, auth)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var created struct{ ID string }
	if e = json.Unmarshal(r.Body.Bytes(), &created); e != nil {
		t.Fatal(e)
	}
	ref := publishTestResource(t, f.source, created.ID)
	grant := grantTestResource(t, f.gateway, f.admin, ref, f.consumer.snapshot().NodeID)
	waitFor(t, func() bool {
		f.consumer.bindings.mu.Lock()
		defer f.consumer.bindings.mu.Unlock()
		_, ok := f.consumer.bindings.view.grant(grant.Ref)
		return ok
	})
	spec := model.AccessSpec{Mode: "port", Protocol: "udp", Listen: accessTestAddress(t), Adapters: []string{connectivity.DatagramStreamAdapter}}
	req := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Grant: grant.Ref, Access: spec, Profile: connectivity.StreamWireGuardProfile, PathPolicy: "https", Enabled: true}}
	r = call(f.consumer.Handler(), "POST", "/api/bindings", req, f.local)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var binding model.AccessBinding
	if e = json.Unmarshal(r.Body.Bytes(), &binding); e != nil {
		t.Fatal(e)
	}
	f.ready(t, binding)
	clients := []net.Conn{}
	for range 2 {
		c, e := net.Dial("udp", binding.Access.Listen)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	for round := range 3 {
		for i, c := range clients {
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, e = c.Write([]byte{byte(i), byte(round)}); e != nil {
				t.Fatal(e)
			}
		}
		for i, c := range clients {
			b := make([]byte, 128)
			n, e := c.Read(b)
			if e != nil || n != 2 || b[0] != byte(i) || b[1] != byte(round) {
				t.Fatal("UDP reply isolation", i, n, e)
			}
		}
	}
	if r = call(f.gateway.ConsoleHandler(), "DELETE", "/api/resources/grants/"+grant.Ref.ID, nil, f.admin); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	faultEventually(t, 8*time.Second, func() bool { d, _ := f.status(binding); return d.Code == "grant_revoked" })
	for _, c := range clients {
		c.SetDeadline(time.Now().Add(50 * time.Millisecond))
		c.Write([]byte("revoked"))
		if _, e = c.Read(make([]byte, 32)); e == nil {
			t.Fatal("revoked port remains usable")
		}
	}
}

func TestDatagramPortFormatAndBudgetFailClosed(t *testing.T) {
	s, b := resourceFixture(t)
	local := model.Service{Kind: "tcp", Protocol: "udp", ID: "udp-port", Name: "udp", Target: "127.0.0.1:53", Enabled: true}
	def, e := publishedDefinition(s.Network, "provider", local)
	if e != nil {
		t.Fatal(e)
	}
	s.Services = []publishedService{{Definition: def, Local: local}}
	s.Grants = nil
	s.Schema = 8
	if s.validate() == nil {
		t.Fatal("old format accepted UDP declaration")
	}
	s.Schema = 9
	g, e := createResourceGrant(s, grantRequest{ID: security.RandomID(), Service: def.Ref, Consumer: "consumer", Limits: model.ResourceLimits{Sessions: 1, ByPayload: map[model.Payload]int{model.Datagram: 1}}})
	if e != nil {
		t.Fatal(e)
	}
	s.Grants = []model.AccessGrant{g}
	b.Grant = g.Ref
	b.Access = model.AccessSpec{Mode: "port", Protocol: "udp", Listen: accessTestAddress(t), Adapters: []string{connectivity.DatagramStreamAdapter}}
	if s.validate() != nil {
		t.Fatal("new format invalid")
	}
	p, e := resourceRule(s, b)
	if e != nil || p.Protocol != "udp-fixed" {
		t.Fatal("UDP planning", e)
	}
	if _, e = legacyServicePlan(local, "tcp"); e == nil {
		t.Fatal("legacy path turned UDP service into TCP")
	}
	b.Access.Protocol = "tcp"
	b.Access.Adapters = nil
	if _, e = resourceRule(s, b); e == nil {
		t.Fatal("TCP access bypassed UDP service contract")
	}
	b.Access.Protocol = "udp"
	b.Access.Adapters = []string{connectivity.DatagramStreamAdapter}
	s.Grants[0].Limits.ByPayload = map[model.Payload]int{model.Stream: 1}
	if _, e = resourceRule(s, b); e == nil {
		t.Fatal("UDP borrowed stream budget")
	}
}
