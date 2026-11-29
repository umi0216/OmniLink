package ipam

import (
	"reflect"
	"stunturn/internal/model"
	"testing"
	"time"
)

func testPool(prefixes ...string) model.AddressPool {
	return model.AddressPool{Schema: 1, Ref: model.ResourceRef{Network: "n", ID: "pool", Revision: "r"}, Name: "mesh", RoutingDomain: "mesh", Prefixes: prefixes, Enabled: true}
}
func testReservation(prefix string) model.AddressAllocation {
	return model.AddressAllocation{Schema: 1, Ref: model.ResourceRef{Network: "n", ID: "a", Revision: "r"}, RoutingDomain: "mesh", Owner: "node", Generation: 1, Prefixes: []string{prefix}, ExpiresAt: time.Now().Add(-time.Hour)}
}
func TestAtomicDualStackAndTombstones(t *testing.T) {
	p := testPool("10.90.0.0/29", "fd42:90::/120")
	got, err := Hosts(p, []model.AddressAllocation{testReservation("10.90.0.1/32"), testReservation("fd42:90::1/128")}, 2)
	if err != nil || !reflect.DeepEqual(got, []string{"10.90.0.2/32", "10.90.0.3/32", "fd42:90::2/128", "fd42:90::3/128"}) {
		t.Fatal(got, err)
	}
	// IPv4 exhaustion must not yield partial IPv6 ownership.
	got, err = Hosts(p, []model.AddressAllocation{testReservation("10.90.0.0/29")}, 1)
	if err == nil || got != nil {
		t.Fatal("partial allocation", got, err)
	}
}
func TestIPv6SkipsEntireOccupiedPrefix(t *testing.T) {
	p := testPool("fd42::/32")
	got, err := Hosts(p, []model.AddressAllocation{testReservation("fd42::/48")}, 1)
	if err != nil || len(got) != 1 || got[0] != "fd42:0:1::/128" {
		t.Fatal(got, err)
	}
}
func TestPoolBoundariesAndIsolation(t *testing.T) {
	for _, prefix := range []string{"10.90.0.1/32", "fd42::1/128"} {
		p := testPool(prefix)
		got, err := Hosts(p, nil, 1)
		if err != nil || got[0] != prefix {
			t.Fatal(got, err)
		}
		if _, err = Hosts(p, nil, 2); err == nil {
			t.Fatal("overflow")
		}
		a := testReservation(prefix)
		a.RoutingDomain = "another"
		if _, err = Hosts(p, []model.AddressAllocation{a}, 1); err != nil {
			t.Fatal(err)
		}
		p.Enabled = false
		if _, err = Hosts(p, nil, 1); err == nil {
			t.Fatal("disabled pool")
		}
	}
	if _, err := Hosts(testPool("10.90.0.0/30"), nil, 3); err == nil {
		t.Fatal("IPv4 broadcast allocated")
	}
	if got, err := Hosts(testPool("10.90.0.0/31"), nil, 2); err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
}
