package app

import (
	"crypto/ed25519"
	"encoding/base64"
	"reflect"
	"testing"

	"stunturn/internal/cluster"
)

func TestClusterNamesBindToIdentityNotLabel(t *testing.T) {
	g, _ := enrollmentFixture(t)
	m := managerFixture(t)
	m.raftMemberID = "local-controller"
	identity := m.snapshot()
	key := base64.RawURLEncoding.EncodeToString(ed25519.PrivateKey(identity.IdentityKey).Public().(ed25519.PublicKey))
	if e := g.store.update(func(d *DiskState) error {
		d.Nodes = []EnrolledNode{
			{ID: "device-a", Name: "同名节点", PublicKey: "key-a"}, {ID: "device-b", Name: "同名节点", PublicKey: "key-b"},
			{ID: "controller-c", Name: "不能冒认", PublicKey: "other-key"},
			{ID: "d1", Name: "ambiguous-one", PublicKey: "ambiguous"}, {ID: "d2", Name: "ambiguous-two", PublicKey: "ambiguous"},
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	members := []cluster.Member{{Peer: cluster.Peer{ID: "controller-a", PublicKey: "key-a"}}, {Peer: cluster.Peer{ID: "controller-b", PublicKey: "key-b"}}, {Peer: cluster.Peer{ID: "controller-c", PublicKey: "key-c"}}, {Peer: cluster.Peer{ID: "controller-d", PublicKey: "ambiguous"}}, {Peer: cluster.Peer{ID: m.raftMemberID, PublicKey: key}}}
	m.identity.Name = "本节点名称"
	original := append([]cluster.Member(nil), members...)
	status := map[string]any{"members": members, "leader_id": "controller-a"}
	names := namedClusterStatus(status, m, g.store)["member_names"].(map[string]string)
	if names["controller-a"] != "同名节点" || names["controller-b"] != "同名节点" || names[m.raftMemberID] != "本节点名称" {
		t.Fatal(names)
	}
	if names["controller-c"] != "" || names["controller-d"] != "" {
		t.Fatal("unrelated/ambiguous identity assigned a name", names)
	}
	if !reflect.DeepEqual(members, original) || status["leader_id"] != "controller-a" {
		t.Fatal("presentation changed consensus identity")
	}
	if e := g.store.update(func(d *DiskState) error { d.Nodes[0].Name = "改名"; return nil }); e != nil {
		t.Fatal(e)
	}
	if namedClusterStatus(status, m, g.store)["member_names"].(map[string]string)["controller-a"] != "改名" {
		t.Fatal("name not refreshed")
	}
	if status["leader_id"] != "controller-a" {
		t.Fatal("rename changed leader")
	}
}
