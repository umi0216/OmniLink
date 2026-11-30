package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

func TestSSHBindingsProxyAndPacketRecoveryRevocation(t *testing.T) {
	testServiceStreamRecovery(t, connectivity.SSHProfile, "SSH")
}
func testServiceStreamRecovery(t *testing.T, profile, securityName string) {
	f := newPathFaultFixture(t, false)
	bindings := []model.AccessBinding{}
	for _, packet := range []bool{false, true} {
		spec := model.AccessSpec{Mode: "proxy", Protocol: "http", Listen: accessTestAddress(t), Networks: []string{"tcp"}, Families: []string{"ipv4"}}
		if packet {
			spec.Mode = "packet-listener"
			spec.Protocol = "ipv4"
			spec.Adapters = []string{connectivity.PacketTCPAdapter}
		}
		req := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Grant: f.grant.Ref, Access: spec, Profile: profile, PathPolicy: "https", Enabled: true}}
		r := call(f.consumer.Handler(), "POST", "/api/bindings", req, f.local)
		if r.Code != 200 {
			t.Fatal(r.Body.String())
		}
		var b model.AccessBinding
		if e := json.Unmarshal(r.Body.Bytes(), &b); e != nil {
			t.Fatal(e)
		}
		bindings = append(bindings, b)
	}
	proxy, packet := bindings[0], bindings[1]
	f.ready(t, bindings...)
	_, before := f.status(proxy)
	if before.Path == nil || before.Path.Security != securityName || before.Execution.Pipeline.Profile != profile {
		t.Fatal("SSH not negotiated", before)
	}
	c := accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	accessTestEcho(t, c, "ssh actual proxy")
	c.Close()
	faultPacketEcho(t, f.ctx, packet, "same grant TCP packet adaptation over SSH")
	f.cut()
	faultEventually(t, 8*time.Second, func() bool { d, _ := f.status(proxy); return d.Code != "ready" })
	f.blocked.Store(false)
	f.ready(t, bindings...)
	_, after := f.status(proxy)
	if after.Path == nil || after.Path.ID == before.Path.ID || after.Path.Security != securityName {
		t.Fatal("SSH not rebuilt", after)
	}
	c = accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	accessTestEcho(t, c, "SSH after path recovery")
	defer c.Close()
	r := call(f.gateway.ConsoleHandler(), "DELETE", "/api/resources/grants/"+f.grant.Ref.ID, nil, f.admin)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	faultEventually(t, 8*time.Second, func() bool { d, _ := f.status(proxy); return d.Code == "grant_revoked" })
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, e := c.Read(make([]byte, 1)); e == nil {
		t.Fatal("revoked stream accepted")
	} else if n, ok := e.(net.Error); ok && n.Timeout() {
		t.Fatal("revoked idle stream left open")
	}
	for _, b := range bindings {
		conn, e := net.DialTimeout("tcp", b.Access.Listen, time.Second)
		if e == nil {
			conn.Close()
			t.Fatal("revoked acquisition still listening")
		}
	}
}
func TestSSHProfileRejectsUnsupportedPathAndUDP(t *testing.T) {
	testServiceStreamUnsupported(t, connectivity.SSHProfile)
}
func testServiceStreamUnsupported(t *testing.T, profile string) {
	s, b := resourceFixture(t)
	b.Profile = profile
	if p, e := resourceRule(s, b); e != nil || validateExecution(p) != nil {
		t.Fatal("SSH proxy plan", e)
	}
	for _, path := range []string{"direct", "turn-udp", "turn-tcp", "turn-tls"} {
		b.PathPolicy = path
		if validBindingShape(b) == nil {
			t.Fatal("SSH falsely claimed datagram path", path)
		}
	}
	b.PathPolicy = "https"
	b.Access.Networks = []string{"tcp", "udp"}
	if _, e := resourceRule(s, b); e == nil {
		t.Fatal("SSH silently dropped UDP")
	}
}

func TestSSHFixedServiceCannotSelectAnotherTarget(t *testing.T) {
	testServiceStreamFixed(t, connectivity.SSHProfile)
}
func testServiceStreamFixed(t *testing.T, profile string) {
	f := newPathFaultFixture(t, false)
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := target.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	defer func() { target.Close(); <-done }()

	r := call(f.source.Handler(), "POST", "/api/services", model.Service{Name: "fixed SSH service", Kind: "tcp", Target: target.Addr().String(), Enabled: true}, clientLogin(t, f.source))
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var service model.Service
	for _, s := range f.source.peering.report().Services {
		if s.Kind == "tcp" {
			service = s
		}
	}
	ref := publishTestResource(t, f.source, service.ID)
	grant := grantTestResource(t, f.gateway, f.admin, ref, f.consumer.snapshot().NodeID)
	faultEventually(t, 8*time.Second, func() bool {
		f.consumer.bindings.mu.Lock()
		defer f.consumer.bindings.mu.Unlock()
		_, ok := f.consumer.bindings.view.grant(grant.Ref)
		return ok
	})
	request := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Grant: grant.Ref, Profile: profile, PathPolicy: "https", Enabled: true, Access: model.AccessSpec{Mode: "port", Protocol: "tcp", Listen: accessTestAddress(t)}}}
	r = call(f.consumer.Handler(), "POST", "/api/bindings", request, f.local)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var b model.AccessBinding
	if e := json.Unmarshal(r.Body.Bytes(), &b); e != nil {
		t.Fatal(e)
	}
	f.ready(t, b)
	c, e := net.Dial("tcp", b.Access.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	accessTestEcho(t, c, "SSH fixed service")
	f.source.peering.mu.Lock()
	var rule PeerRule
	for _, p := range f.source.peering.rules {
		if p.Binding != nil && *p.Binding == b.Ref {
			rule = p
		}
	}
	f.source.peering.mu.Unlock()
	if out, e := f.source.dialPeerTarget(f.ctx, rule, "1.1.1.1:443"); e == nil {
		out.Close()
		t.Fatal("fixed service changed target")
	}
}

func TestSSHProxyConnectLargeHTTPResponse(t *testing.T) {
	testServiceStreamLargeHTTP(t, connectivity.SSHProfile)
}
func testServiceStreamLargeHTTP(t *testing.T, profile string) {
	f := newPathFaultFixture(t, false)
	body := bytes.Repeat([]byte("SSH HTTP response"), 8192)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer backend.Close()
	f.source.exitDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, backend.Listener.Addr().String())
	}
	req := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Grant: f.grant.Ref, Access: model.AccessSpec{Mode: "proxy", Protocol: "http", Listen: accessTestAddress(t), Networks: []string{"tcp"}, Families: []string{"ipv4"}}, Profile: profile, PathPolicy: "https", Enabled: true}}
	r := call(f.consumer.Handler(), "POST", "/api/bindings", req, f.local)
	if r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	var b model.AccessBinding
	if err := json.Unmarshal(r.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	f.ready(t, b)
	for i := 0; i < 5; i++ {
		conn := accessTestProxy(t, b.Access.Listen, "8.8.8.8:443")
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: service.example\r\nConnection: close\r\n\r\n")
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		got, err := io.ReadAll(response.Body)
		response.Body.Close()
		conn.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatal("truncated HTTP body", len(got), err)
		}
	}
	proxyURL, _ := url.Parse("http://" + b.Access.Listen)
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get("http://8.8.8.8:443/")
	if err != nil {
		t.Fatal("absolute HTTP proxy", err)
	}
	got, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal("absolute HTTP body truncated", len(got), err)
	}

}
