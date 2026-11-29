package connectivity

import "testing"

func TestICEUnderlayExcludesManagedOverlay(t *testing.T) {
	for _, selected := range []string{"", "eth0", "ol-mesh"} {
		for _, name := range []string{"ol-mesh", "ol-egress", "ol-site"} {
			if iceInterfaceAllowed(selected, name) {
				t.Fatal("ICE may recurse through managed overlay", selected, name)
			}
		}
	}
	if !iceInterfaceAllowed("", "eth0") || !iceInterfaceAllowed("eth0", "eth0") || iceInterfaceAllowed("eth0", "wlan0") || !iceInterfaceAllowed("", "wlan0") {
		t.Fatal("physical interface selection changed")
	}
}
