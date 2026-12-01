package app

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"sync/atomic"
	"testing"
	"time"
)

func TestNetworkManagementRequiresAdminAndCSRF(t *testing.T) {
	m := managerFixture(t)
	var hits atomic.Int32
	dir, e := os.MkdirTemp("", "omnilink-network-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"available":true,"transactions":[]}`))
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	m.config.NetworkSocket = socket
	handler := m.Handler()
	if r := call(handler, "GET", "/api/network", nil, nil); r.Code != 401 {
		t.Fatal(r.Code)
	}
	if r := call(handler, "POST", "/api/network/apply", map[string]any{}, nil); r.Code != 401 {
		t.Fatal(r.Code)
	}
	headers := clientLogin(t, m)
	noCSRF := map[string]string{"Cookie": headers["Cookie"]}
	if r := call(handler, "POST", "/api/network/apply", map[string]any{}, noCSRF); r.Code != 403 {
		t.Fatal(r.Code)
	}
	if hits.Load() != 0 {
		t.Fatal("unauthenticated request reached privileged helper")
	}
	if r := call(handler, "GET", "/api/network", nil, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r := call(handler, "POST", "/api/network/plan", network.Request{Owner: network.Owner{Network: "local-system", Node: "local", Binding: "ol-test"}}, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if hits.Load() != 2 {
		t.Fatal("authorized local request not forwarded")
	}
	if r := call(handler, "POST", "/api/network/execute", map[string]any{}, headers); r.Code == 200 {
		t.Fatal("arbitrary helper action accepted")
	}
	if hits.Load() != 2 {
		t.Fatal("unknown operation reached helper")
	}
	for _, action := range []string{"lease", "select"} {
		if r := call(handler, "POST", "/api/network/"+action, map[string]any{}, headers); r.Code != 403 {
			t.Fatal("internal execution exposed", action, r.Code)
		}
	}
	if hits.Load() != 2 {
		t.Fatal("internal operation reached helper from browser")
	}
	// Console route refers to the local node, without a leader/authority dependency.
	g, _ := enrollmentFixture(t)
	g.local = m
	c, csrf := login(t, g)
	if r := call(g.ConsoleHandler(), "GET", "/api/system/network", nil, map[string]string{"Cookie": c, "X-CSRF-Token": csrf}); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
}
func TestNetworkManagementDisabledByDefault(t *testing.T) {
	m := managerFixture(t)
	headers := clientLogin(t, m)
	if r := call(m.Handler(), "GET", "/api/network", nil, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r := call(m.Handler(), "POST", "/api/network/apply", map[string]any{}, headers); r.Code != 409 {
		t.Fatal(r.Body.String())
	}
}

func TestNetworkPlanUsesSourceAuthorityNotInterfaceAddress(t *testing.T) {
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	state, b := resourceFixture(t)
	testGrantSources(state, &state.Grants[0], "10.40.0.0/24")
	b.Access = model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: b.Access.Listen, Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{connectivity.PacketTCPAdapter}}
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(state, time.Now().Add(time.Minute))
	spec, _ := json.Marshal(network.InterfaceSpec{Name: "ol-one", MTU: 1200, Addresses: []string{"10.40.0.2/32", "10.40.0.3/32"}})
	request := network.Request{Owner: network.Owner{Network: state.Network, Node: b.Consumer, Binding: b.Ref.ID}, Revision: b.Ref.Revision, Resources: []network.Resource{{Kind: network.TUN, ID: "interface", Spec: spec}}}
	if err := m.validateNetworkBinding(request); err != nil {
		t.Fatal("multiple owned addresses", err)
	}
	selector, _ := json.Marshal(network.RuleSpec{Source: "10.40.0.128/25"})
	request.Resources = append(request.Resources, network.Resource{Kind: network.Rule, ID: "source", Spec: selector})
	if err := m.validateNetworkBinding(request); err != nil {
		t.Fatal("authorized source selector", err)
	}
	request.Resources[1].Spec, _ = json.Marshal(network.RuleSpec{Source: "10.40.0.0/16"})
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("source selector widened grant")
	}
	request.Resources = request.Resources[:1]
	for _, addresses := range [][]string{nil, {"10.40.0.7/32"}} {
		request.Resources[0].Spec, _ = json.Marshal(network.InterfaceSpec{Name: "ol-one", MTU: 1200, Addresses: addresses})
		if err := m.validateNetworkBinding(request); err != nil {
			t.Fatal("valid interface choice", err)
		}
	}
	request.Resources[0].Spec, _ = json.Marshal(network.InterfaceSpec{Name: "ol-one", MTU: 1200, Addresses: []string{"10.41.0.2/32"}})
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("NIC configuration minted source ownership")
	}
	request.Resources[0].Spec = spec
	request.Revision = "old"
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("old binding revision")
	}
	request.Revision = b.Ref.Revision
	state.Addresses[0].Enabled = false
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("revoked allocation")
	}
	state.Addresses[0].Enabled = true
	m.bindings.lease.Revoke()
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("expired view")
	}
}

func TestHostManagementBoundaryAndLogAuthentication(t *testing.T) {
	m := managerFixture(t)
	handler := m.Handler()
	for _, path := range []string{"/api/logs?kind=access", "/api/logs?kind=runtime"} {
		if r := call(handler, "GET", path, nil, nil); r.Code != 401 {
			t.Fatalf("anonymous logs: %d", r.Code)
		}
	}
	headers := clientLogin(t, m)
	noCSRF := map[string]string{"Cookie": headers["Cookie"]}
	input := map[string]any{"interface": "ol-lan", "text": "iptables -A INPUT -i ol-lan -p tcp --dport 443 -j ACCEPT"}
	if r := call(handler, "POST", "/api/network/host-import", input, noCSRF); r.Code != 403 {
		t.Fatal("translation bypassed CSRF", r.Code)
	}
	if r := call(handler, "POST", "/api/network/host-import", input, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	input["text"] = "iptables -F"
	if r := call(handler, "POST", "/api/network/host-import", input, headers); r.Code != 400 {
		t.Fatal("unsafe import accepted", r.Code)
	}
	if r := call(handler, "GET", "/api/logs?kind=runtime", nil, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	s := network.HostSpec{Name: "ol-lan", Kind: "bridge", MTU: 1500, Addresses: []string{"192.0.2.1/24"}, Zone: network.HostZone{Input: "drop", Output: "accept", Forward: "drop"}}
	b, _ := json.Marshal(s)
	request := network.Request{Owner: network.Owner{Network: "local-system", Node: "local", Binding: "lan"}, Revision: "r", Resources: []network.Resource{{Kind: network.HostNetwork, ID: "lan", Spec: b}}}
	if e := m.validateNetworkBinding(request); e != nil {
		t.Fatal(e)
	}
	request.Owner.Network = "mesh"
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("LAN resource masquerades as Mesh authorization")
	}
	request.Owner.Network = "local-system"
	request.Resources = append(request.Resources, network.Resource{Kind: network.Route, ID: "bypass", Spec: json.RawMessage(`{}`)})
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("LAN plan smuggles unrelated route")
	}
	g := newTestGateway(t)
	if r := call(g.ConsoleHandler(), "GET", "/api/logs?kind=access", nil, nil); r.Code != 401 {
		t.Fatal("console anonymous logs", r.Code)
	}
	cookie, csrf := login(t, g)
	if r := call(g.ConsoleHandler(), "GET", "/api/logs?kind=access", nil, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
}
