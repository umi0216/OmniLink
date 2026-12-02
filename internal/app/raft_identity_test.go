package app

import (
	"strings"
	"testing"
)

func TestRaftMemberIDResolution(t *testing.T) {
	for _, v := range []struct {
		selected, existing, want string
		bad                      bool
	}{
		{"office-a", "", "office-a", false}, {"office-a", "office-a", "office-a", false},
		{"", "primary", "primary", false}, {"", "witness", "witness", false},
		{"office-a", "primary", "", true}, {"Origin", "", "", true}, {"../node", "", "", true}, {"", "", "", true},
	} {
		t.Run(v.selected+"/"+v.existing, func(t *testing.T) {
			seed := &ClusterConfig{ID: v.existing, Peers: []ClusterPeer{{ID: "peer"}}}
			c := NodeConfig{RaftMemberID: v.selected, Cluster: seed}
			id, e := resolveRaftMemberID(&c)
			if (e != nil) != v.bad {
				t.Fatal(id, e)
			}
			if !v.bad && (id != v.want || c.Cluster.ID != v.want) {
				t.Fatal("ID not applied", c.Cluster.ID)
			}
			if seed.ID != v.existing || seed.Peers[0].ID != "peer" {
				t.Fatal("seed config mutated")
			}
		})
	}
	c := NodeConfig{RaftMemberID: "future-controller"}
	if id, e := resolveRaftMemberID(&c); e != nil || id != c.RaftMemberID || c.Cluster != nil || c.Plane != nil || len(c.Roles) != 0 {
		t.Fatal("selection granted a role", e)
	}
	for _, id := range []string{"A", "0node", "a_b", strings.Repeat("a", 64)} {
		c := NodeConfig{RaftMemberID: id}
		if _, e := resolveRaftMemberID(&c); e == nil {
			t.Fatal("invalid reserved identity accepted", id)
		}
	}
}
func TestRaftMemberIDProfileReadOnly(t *testing.T) {
	m := managerFixture(t)
	m.raftMemberID = "office-a"
	h := m.Handler()
	headers := clientLogin(t, m)
	if r := call(h, "GET", "/api/profile", nil, nil); r.Code != 401 {
		t.Fatal(r.Code)
	}
	r := call(h, "GET", "/api/profile", nil, headers)
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"raft_member_id":"office-a"`) || !strings.Contains(r.Body.String(), `"raft_enabled":false`) {
		t.Fatal(r.Body.String())
	}
	if r = call(h, "PUT", "/api/profile", map[string]string{"name": "new name", "raft_member_id": "replacement"}, headers); r.Code != 400 {
		t.Fatal("ID rename accepted", r.Code)
	}
	if r = call(h, "PUT", "/api/profile", nodeProfile{"new name"}, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if r = call(h, "POST", "/api/forget", map[string]any{}, headers); r.Code != 200 {
		t.Fatal(r.Body.String())
	}
	if m.raftMemberID != "office-a" || m.cluster != nil {
		t.Fatal("display name/forget changed membership identity")
	}
}
