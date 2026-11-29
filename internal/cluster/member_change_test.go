package cluster

import (
	"context"
	"testing"
	"time"
)

func TestMemberChangesRequireCatchupAndConfigurationIndex(t *testing.T) {
	f := launchTopology(t, 3, 1, -1)
	f.append(t, "before-membership")
	n := f.nodes[f.leader(t)]
	id := f.nodes[3].config.ID
	index, err := n.ConfigurationIndex()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	if _, err = n.ChangeMember(ctx, "promote", id, index, func(context.Context, string) (uint64, error) { return 0, nil }); err == nil {
		t.Fatal("lagging replica promoted")
	}
	cancel()
	members, _, _ := n.Members()
	for _, m := range members {
		if m.ID == id && m.Suffrage != "nonvoter" {
			t.Fatal("failed promotion changed suffrage")
		}
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	index, err = n.ChangeMember(ctx, "promote", id, index, func(context.Context, string) (uint64, error) { return f.nodes[3].AppliedIndex(), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.ChangeMember(ctx, "remove", id, index-1, nil); err == nil {
		t.Fatal("stale index accepted")
	}
	index, err = n.ChangeMember(ctx, "demote", id, index, nil)
	if err != nil {
		t.Fatal(err)
	}
	index, err = n.ChangeMember(ctx, "remove", id, index, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.ChangeMember(ctx, "remove", n.config.ID, index, nil); err == nil {
		t.Fatal("removed serving leader")
	}
	if n.Status()["voter_count"] != 3 {
		t.Fatal("unexpected voter count")
	}
	trust := []Peer{}
	for _, peer := range n.config.Peers {
		if peer.ID != id {
			trust = append(trust, peer)
		}
	}
	if err = n.SetPeers(trust); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.Peer(id); ok {
		t.Fatal("removed transport remains trusted")
	}
	if _, err = n.ChangeMember(ctx, "add_nonvoter", id, index, nil); err == nil {
		t.Fatal("untrusted identity admitted")
	}
}
