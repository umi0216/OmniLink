package app

import (
	"encoding/json"
	"testing"

	"stunturn/internal/model"
	"stunturn/internal/platform/network"
)

func TestManagedTUNRequiresExactAuthorizedPacketBinding(t *testing.T) {
	b := model.AccessBinding{Ref: model.ResourceRef{Network: "n", ID: "b", Revision: "r"}, Consumer: "B", Enabled: true, Access: model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: "127.0.0.1:18090"}}
	spec, _ := json.Marshal(network.InterfaceSpec{Name: "ol-one", MTU: 1200})
	s := network.Status{Owner: network.Owner{Network: "n", Node: "B", Binding: "b"}, AppliedRevision: "r", Transaction: "tx", Phase: "confirmed", Owned: []network.Resource{{Kind: network.TUN, ID: "i", Spec: spec}}}
	if len(managedTUNs([]network.Status{s}, []model.AccessBinding{b}, "B", true)) != 1 {
		t.Fatal("current binding rejected")
	}
	for _, change := range []func(*network.Status){func(s *network.Status) { s.Owner.Node = "other" }, func(s *network.Status) { s.AppliedRevision = "old" }, func(s *network.Status) { s.Owner.Binding = "other" }, func(s *network.Status) { s.Owner.Network = "other" }, func(s *network.Status) { s.Phase = "recovering" }, func(s *network.Status) { s.Error = "external change" }} {
		changed := s
		change(&changed)
		if len(managedTUNs([]network.Status{changed}, []model.AccessBinding{b}, "B", true)) != 0 {
			t.Fatal("stale/foreign network plan attached")
		}
	}
	if len(managedTUNs([]network.Status{s}, []model.AccessBinding{b}, "B", false)) != 0 {
		t.Fatal("expired authorization attached")
	}
	b.Enabled = false
	if len(managedTUNs([]network.Status{s}, []model.AccessBinding{b}, "B", true)) != 0 {
		t.Fatal("disabled binding attached")
	}
	b.Enabled = true
	b.Access.Mode = "proxy"
	if len(managedTUNs([]network.Status{s}, []model.AccessBinding{b}, "B", true)) != 0 {
		t.Fatal("stream binding treated as packet")
	}
}
