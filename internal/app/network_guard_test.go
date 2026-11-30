package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
	"testing"
	"time"
)

func guardFixture(t *testing.T) (*ClientManager, *resourceState, network.Request) {
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	state, b := resourceFixture(t)
	testGrantSources(state, &state.Grants[0], "10.40.0.0/24")
	b.Access = model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: b.Access.Listen, Networks: []string{"tcp"}, Families: []string{"ipv4"}, Adapters: []string{connectivity.PacketTCPAdapter}}
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(state, time.Now().Add(time.Minute))
	resource := func(k network.Kind, id string, s any) network.Resource {
		data, _ := json.Marshal(s)
		return network.Resource{Kind: k, ID: id, Spec: data}
	}
	r := network.Request{KernelGuard: true, Owner: network.Owner{Network: state.Network, Node: b.Consumer, Binding: b.Ref.ID}, Revision: b.Ref.Revision, Resources: []network.Resource{
		resource(network.TUN, "iface", network.InterfaceSpec{Name: "ol-one", MTU: 1200, Addresses: []string{"10.40.0.2/32"}}),
		resource(network.Route, "routes", network.RouteSpec{Table: 20300, Routes: []network.RouteEntry{{Destination: "8.8.8.0/24", Interface: "ol-one", Metric: 10}, {Destination: "8.8.8.0/24", Blackhole: true, Metric: 32760}}}),
	}}
	return m, state, r
}
func TestKernelGuardDerivedFromAuthorityAndBoundedLease(t *testing.T) {
	m, state, r := guardFixture(t)
	prepared, until, e := m.prepareKernelGuard(r, true)
	if e != nil {
		t.Fatal(e)
	}
	if len(prepared.Resources) != 3 || time.Until(until) > network.MaxGuardLease {
		t.Fatal("unbounded or absent policy")
	}
	g, e := network.DecodeGuard(prepared.Resources[1])
	if e != nil || len(g.Sources) != 1 || g.Sources[0] != "10.40.0.0/24" || len(g.Ports) != 1 || g.Ports[0] != 443 {
		t.Fatal("policy did not use authority", g, e)
	}
	if _, _, e = m.prepareKernelGuard(prepared, false); e != nil {
		t.Fatal(e)
	}
	g.Sources = []string{"10.0.0.0/8"}
	prepared.Resources[1].Spec, _ = json.Marshal(g)
	if _, _, e = m.prepareKernelGuard(prepared, false); e == nil {
		t.Fatal("browser widened source range")
	}
	if _, _, e = m.prepareKernelGuard(prepared, true); e == nil {
		t.Fatal("handwritten policy")
	}
	r.Resources[1].Spec, _ = json.Marshal(network.RouteSpec{Table: 20300, Routes: []network.RouteEntry{{Destination: "8.0.0.0/6", Interface: "ol-one"}}})
	if _, _, e = m.prepareKernelGuard(r, true); e == nil {
		t.Fatal("CIDR containing private addresses")
	}
	state.Grants[0].Enabled = false
	if _, _, e = m.prepareKernelGuard(prepared, false); e == nil {
		t.Fatal("revoked grant renewed")
	}
}

func TestDefaultCaptureUsesCurrentExitAuthority(t *testing.T) {
	m, state, r := guardFixture(t)
	r.Capture = &network.CaptureSpec{Bypass: []string{"192.0.2.8/32"}}
	r.Resources[1].Spec, _ = json.Marshal(network.RouteSpec{Table: 20300, Routes: []network.RouteEntry{{Destination: "0.0.0.0/0", Interface: "ol-one", Source: "10.40.0.2", Metric: 10}, {Destination: "0.0.0.0/0", Blackhole: true, Metric: 32760}}})
	prepared, _, err := m.prepareKernelGuard(r, true)
	if err != nil {
		t.Fatal(err)
	}
	g, err := network.DecodeGuard(prepared.Resources[1])
	if err != nil || !g.PublicOnly || g.Capture == nil || len(g.Ports) != 1 || g.Ports[0] != 443 {
		t.Fatal("default expanded policy", g, err)
	}
	if _, _, err = m.prepareKernelGuard(prepared, false); err != nil {
		t.Fatal(err)
	}
	g.PublicOnly = false
	prepared.Resources[1].Spec, _ = json.Marshal(g)
	if _, _, err = m.prepareKernelGuard(prepared, false); err == nil {
		t.Fatal("default target policy widened")
	}
	r.KernelGuard = false
	if _, _, err = m.prepareKernelGuard(r, true); err == nil {
		t.Fatal("unguarded default")
	}
	r.KernelGuard = true
	state.Grants[0].Enabled = false
	if _, _, err = m.prepareKernelGuard(r, true); err == nil {
		t.Fatal("revoked default capture")
	}
}
func TestKernelGuardRenewalSurvivesControlFaultOnlyWithinLease(t *testing.T) {
	m, state, r := guardFixture(t)
	prepared, _, e := m.prepareKernelGuard(r, true)
	if e != nil {
		t.Fatal(e)
	}
	// No controller call is involved. Capture real helper protocol requests.
	dir, e := os.MkdirTemp("", "guard-socket-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	m.config.NetworkSocket = filepath.Join(dir, "s")
	listener, e := net.Listen("unix", m.config.NetworkSocket)
	if e != nil {
		t.Fatal(e)
	}
	calls := make(chan network.GuardLease, 8)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var lease network.GuardLease
		if r.URL.Path != "/lease" {
			t.Error(r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&lease)
		calls <- lease
		w.Write([]byte(`{"ok":true}`))
	})}
	go server.Serve(listener)
	defer server.Close()
	status := network.Status{Owner: r.Owner, AppliedRevision: r.Revision, Owned: prepared.Resources, Transaction: "test", Phase: "confirmed"}
	if e = m.renewNetworkGuard(context.Background(), status); e != nil {
		t.Fatal(e)
	}
	first := <-calls
	if !first.Until.After(time.Now()) || time.Until(first.Until) > network.MaxGuardLease {
		t.Fatal("unbounded renewal")
	}
	// Status lists include all executors. The ordinary Binding worker must not
	// send zero leases for independently managed native Mesh or Frame domains.
	for _, owner := range []string{"mesh-native", "frame-one", "frame-two"} {
		other := status
		other.Owner.Binding = owner
		if e = m.renewNetworkGuard(context.Background(), other); e != nil {
			t.Fatal("unrelated executor affected Binding reconciliation", e)
		}
	}
	select {
	case lease := <-calls:
		t.Fatal("Binding executor mutated another executor's lease", lease)
	default:
	}
	state.Addresses[0].Enabled = false
	if e = m.renewNetworkGuard(context.Background(), status); e == nil {
		t.Fatal("revocation did not stop worker")
	}
	if !(<-calls).Until.IsZero() {
		t.Fatal("revocation did not clear kernel permission")
	}
	state.Addresses[0].Enabled = true
	m.bindings.lease.Revoke()
	if e = m.renewNetworkGuard(context.Background(), status); e == nil {
		t.Fatal("expired cache accepted")
	}
	if !(<-calls).Until.IsZero() {
		t.Fatal("expired cache renewed")
	}
	headers := clientLogin(t, m)
	if response := call(m.Handler(), "POST", "/api/network/lease", network.GuardLease{}, headers); response.Code != 403 {
		t.Fatal("browser could renew", response.Code)
	}
	select {
	case <-calls:
		t.Fatal("browser reached lease helper")
	default:
	}
}
