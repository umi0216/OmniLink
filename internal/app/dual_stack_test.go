package app

import (
	"encoding/json"
	"testing"
	"time"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/platform/network"
)

func TestDualStackSchemaRequiresUpgradedReaders(t *testing.T) {
	_, gateways, _, _ := replicatedCoordinatorsWithResourceVersion(t, map[string]int{"b": 2})
	g := gateways[0]
	g.config.ResourceContracts = true
	cookie, csrf := login(t, g)
	auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	activateTestResources(t, g, auth, "authority-fault-network")
	before := model.Digest(g.store.snapshot().Resources)
	r := call(g.ConsoleHandler(), "POST", "/api/resources/dual-stack/activate", map[string]bool{}, auth)
	if r.Code != 409 || model.Digest(g.store.snapshot().Resources) != before {
		t.Fatal("old reader accepted schema 3", r.Code, r.Body.String())
	}
}

func TestIPv6NetworkBindingChecksAddressFamilyMTUAndRevocation(t *testing.T) {
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	state, b := resourceFixture(t)
	testGrantSources(state, &state.Grants[0], "fd42:40::/64")
	b.Access = model.AccessSpec{Mode: "packet-listener", Protocol: "ip", Listen: b.Access.Listen, Networks: []string{"tcp"}, Families: []string{"ipv6"}, Adapters: []string{connectivity.DualStackTCPAdapter}}
	m.bindings.disk.Bindings = []model.AccessBinding{b}
	m.acceptResourceView(state, time.Now().Add(time.Minute))
	request := network.Request{Owner: network.Owner{Network: state.Network, Node: b.Consumer, Binding: b.Ref.ID}, Revision: b.Ref.Revision}
	set := func(address string, mtu int) {
		spec, _ := json.Marshal(network.InterfaceSpec{Name: "ol-v6", MTU: mtu, Addresses: []string{address}})
		request.Resources = []network.Resource{{Kind: network.TUN, ID: "interface", Spec: spec}}
	}
	set("fd42:40::2/128", 1280)
	if err := m.validateNetworkBinding(request); err != nil {
		t.Fatal(err)
	}
	for _, mtu := range []int{1200, 1500} {
		set("fd42:40::2/128", mtu)
		if m.validateNetworkBinding(request) == nil {
			t.Fatal("unsupported MTU", mtu)
		}
	}
	set("fd42:41::2/128", 1280)
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("unowned source")
	}
	set("fd42:40::2/128", 1280)
	route, _ := json.Marshal(network.RouteSpec{Table: 20300, Routes: []network.RouteEntry{{Destination: "8.8.8.8/32", Interface: "ol-v6", Metric: 10}}})
	request.Resources = append(request.Resources, network.Resource{Kind: network.Route, ID: "route", Spec: route})
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("IPv4 routing on IPv6-only binding")
	}
	request.Resources = request.Resources[:1]
	state.Addresses[0].Enabled = false
	if m.validateNetworkBinding(request) == nil {
		t.Fatal("revoked IPv6 allocation")
	}
}
