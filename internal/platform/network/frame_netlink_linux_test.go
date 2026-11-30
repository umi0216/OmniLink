//go:build linux

package network

import (
	"github.com/mdlayher/netlink"
	"testing"
)

func TestFrameHookOwnershipStrictDevice(t *testing.T) {
	encode := func(attrs ...netlink.Attribute) []byte {
		b, e := netlink.MarshalAttributes(attrs)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	device := func(s string) netlink.Attribute { return netlink.Attribute{Type: 3, Data: append([]byte(s), 0)} }
	for _, tc := range []struct {
		name string
		hook []netlink.Attribute
		want string
	}{
		{"device", []netlink.Attribute{device("ol-frame")}, "ol-frame"},
		{"missing", nil, ""},
		{"compatible dual representation", []netlink.Attribute{device("ol-frame"), {Type: 4 | 0x8000, Data: encode(netlink.Attribute{Type: 1, Data: []byte("ol-frame\x00")})}}, "ol-frame"},
		{"inconsistent dual representation", []netlink.Attribute{device("other"), {Type: 4 | 0x8000, Data: encode(netlink.Attribute{Type: 1, Data: []byte("ol-frame\x00")})}}, ""},
		{"duplicate", []netlink.Attribute{device("ol-frame"), device("another")}, ""},
		{"list", []netlink.Attribute{{Type: 4 | 0x8000, Data: encode(netlink.Attribute{Type: 1, Data: []byte("ol-frame\x00")})}}, "ol-frame"},
		{"wildcard", []netlink.Attribute{{Type: 4 | 0x8000, Data: encode(netlink.Attribute{Type: 2, Data: []byte("ol-\x00")})}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := append([]byte{5, 0, 0, 0}, encode(netlink.Attribute{Type: 1, Data: []byte("table\x00")}, netlink.Attribute{Type: 3, Data: []byte("chain\x00")}, netlink.Attribute{Type: 4 | 0x8000, Data: encode(tc.hook...)})...)
			got, e := frameHookDevice(wire, "table", "chain")
			if tc.want == "" {
				if e == nil {
					t.Fatal("unbounded hook accepted")
				}
			} else if e != nil || got != tc.want {
				t.Fatal(got, e)
			}
			if _, e = frameHookDevice(wire, "foreign", "chain"); e == nil {
				t.Fatal("foreign table accepted")
			}
		})
	}
}
