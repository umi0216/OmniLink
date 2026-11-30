package node

import "testing"

func TestRolesIndependentOfAddressesAndConsensus(t *testing.T) {
	for _, values := range [][]string{{"bridge"}, {"controller"}, {"coordinator"}, {"gateway"}, {"relay"}, {"agent", "router"}, {"controller", "coordinator", "gateway", "relay", "router", "agent"}} {
		roles, err := Parse(values)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range values {
			if !roles.Has(v) {
				t.Fatal("missing role", v)
			}
		}
	}
	for _, values := range [][]string{nil, {"public"}, {"witness"}, {"leader"}, {"controller", "controller"}} {
		if _, err := Parse(values); err == nil {
			t.Fatal("invalid role accepted", values)
		}
	}
}
