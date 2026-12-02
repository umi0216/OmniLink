package ipam

import (
	"reflect"
	"testing"

	"stunturn/internal/model"
)

func TestDelegatedPrefixesAlignmentTombstonesAndAtomicity(t *testing.T) {
	p := testPool("10.90.0.0/24", "fd42:90::/48")
	used := []model.AddressAllocation{testReservation("10.90.0.1/32"), testReservation("10.90.0.64/27"), testReservation("fd42:90::/56")}
	lengths := map[string]int{"ipv4": 27, "ipv6": 64}
	got, err := Prefixes(p, used, 2, lengths)
	want := []string{"10.90.0.32/27", "10.90.0.96/27", "fd42:90:0:100::/64", "fd42:90:0:101::/64"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal(got, err)
	}
	used = append(used, testReservation("fd42:90::/48"))
	if got, err := Prefixes(p, used, 2, lengths); err == nil || got != nil {
		t.Fatal("partial delegation", got, err)
	}
}

func TestDelegationExplicitFamiliesAndContainment(t *testing.T) {
	p := testPool("10.90.0.0/24", "fd42:90::/48")
	for _, lengths := range []map[string]int{{"ipv4": 26}, {"ipv4": 23, "ipv6": 64}, {"ipv4": 33, "ipv6": 64}, {"ipv4": 26, "ipv6": 129}, {"ipv4": 26, "unknown": 64}} {
		if _, err := Prefixes(p, nil, 1, lengths); err == nil {
			t.Fatal("invalid family/scope", lengths)
		}
	}
	got, err := Prefixes(p, nil, 1, map[string]int{"ipv4": 24, "ipv6": 48})
	if err != nil || !reflect.DeepEqual(got, p.Prefixes) {
		t.Fatal(got, err)
	}
	a := testReservation("10.90.0.0/24")
	a.RoutingDomain = "other"
	if _, err := Prefixes(p, []model.AddressAllocation{a}, 1, map[string]int{"ipv4": 24, "ipv6": 48}); err != nil {
		t.Fatal("other domain blocked delegation", err)
	}
	if _, err := Hosts(p, []model.AddressAllocation{testReservation("10.90.0.0/26")}, 1); err != nil {
		t.Fatal(err)
	}
	p.Enabled = false
	if _, err := Prefixes(p, nil, 1, map[string]int{"ipv4": 24, "ipv6": 48}); err == nil {
		t.Fatal("disabled pool delegated")
	}
}
