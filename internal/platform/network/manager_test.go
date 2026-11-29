package network

import (
	"encoding/json"
	"testing"
)

func TestNetworkOwnershipContract(t *testing.T) {
	r := Request{Owner: Owner{Network: "n", Node: "B", Binding: "b"}, Revision: "1", Resources: []Resource{{Kind: TUN, ID: "owned-interface", Spec: json.RawMessage(`{"mtu":1200}`)}}}
	if err := ValidateRequest(r); err != nil {
		t.Fatal(err)
	}
	bad := r
	bad.Owner.Binding = ""
	if ValidateRequest(bad) == nil {
		t.Fatal("unowned resource accepted")
	}
	bad = r
	bad.Resources = append(append([]Resource(nil), r.Resources...), r.Resources[0])
	if ValidateRequest(bad) == nil {
		t.Fatal("duplicate resource accepted")
	}
	bad = r
	bad.Resources = []Resource{{Kind: "shell", ID: "cmd", Spec: json.RawMessage(`{}`)}}
	if ValidateRequest(bad) == nil {
		t.Fatal("shell operation accepted")
	}
}
