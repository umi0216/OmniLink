package netns

import "testing"

func TestScopeIdentityDoesNotUseAddresses(t *testing.T) {
	base := Scope{"network", "node", "blue"}
	if base.Validate() != nil {
		t.Fatal("valid scope rejected")
	}
	for _, other := range []Scope{{"other", "node", "blue"}, {"network", "other", "blue"}, {"network", "node", "red"}} {
		if other.Key() == base.Key() {
			t.Fatal("scope collision")
		}
	}
	for _, bad := range []Scope{{"", "node", "blue"}, {"network", "node", "blue\x00red"}, {"network", "node", " blue"}, {"network", "node", string([]byte{0xff})}} {
		if bad.Validate() == nil {
			t.Fatal("invalid scope accepted")
		}
	}
}
