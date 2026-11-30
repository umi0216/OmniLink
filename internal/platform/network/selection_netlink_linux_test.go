//go:build linux

package network

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestSelectedRuleExactSourceFlags(t *testing.T) {
	r := selectionRequest(t)
	for _, address := range []string{"203.0.113.9", "2001:db8::9"} {
		resource := selectionResource(r, selectedAddress{AddressSelection: AddressSelection{Address: address, Until: time.Now().Add(time.Minute)}, Priority: 20700})
		wire, err := selectedRuleWire(resource)
		if err != nil {
			t.Fatal(err)
		}
		got := append([]byte(nil), wire...)
		got[4] = 252
		attrs, _ := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.FRA_SUPPRESS_PREFIXLEN, Data: []byte{255, 255, 255, 255}}})
		got = append(got, attrs...)
		if !selectedRuleMatches(wire, got) {
			t.Fatal("canonical kernel reply rejected")
		}
		for _, flag := range []uint32{unix.FIB_RULE_FIND_SADDR, unix.FIB_RULE_INVERT} {
			bad := append([]byte(nil), got...)
			binary.NativeEndian.PutUint32(bad[8:], binary.NativeEndian.Uint32(bad[8:])^flag)
			if selectedRuleMatches(wire, bad) {
				t.Fatal("changed flags ignored")
			}
		}
		foreign, _ := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.FRA_FWMARK, Data: []byte{1, 0, 0, 0}}})
		if selectedRuleMatches(wire, append(got, foreign...)) {
			t.Fatal("foreign match ignored")
		}
		if resource.Kind == Rule {
			t.Fatal("internal selected rule became a browser resource")
		}
	}
}
