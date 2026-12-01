package app

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestNodeRenamePreservesIdentityAndSynchronizesAuthority(t *testing.T) {
	g, server := enrollmentFixture(t)
	m := managerFixture(t)
	headers := clientLogin(t, m)
	if rec := call(m.Handler(), "PUT", "/api/profile", nodeProfile{"自定义节点"}, headers); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	if rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": server.URL, "code": mintInvite(t, g), "name": "自定义节点"}, headers); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	before := m.snapshot()
	authority := g.store.snapshot().Nodes[0]
	generation := m.generation
	if rec := call(m.Handler(), "PUT", "/api/profile", nodeProfile{"办公室节点"}, headers); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	after := m.snapshot()
	want := before
	want.Name = "办公室节点"
	if !reflect.DeepEqual(after, want) || m.generation != generation {
		t.Fatal("rename changed identity or connection generation")
	}
	authority.Name = want.Name
	if !reflect.DeepEqual(g.store.snapshot().Nodes[0], authority) {
		t.Fatal("authority changed identity")
	}
	next, err := NewClientManager(m.config)
	if err != nil || next.snapshot().Name != want.Name {
		t.Fatal("name did not persist", err)
	}
	// An authenticated node cannot claim another node's identity using a payload.
	bad := map[string]string{"name": "evil", "node_id": "another-node"}
	if rec := call(g.ConsoleHandler(), "PUT", "/node-api/profile", bad, map[string]string{"X-Node-ID": before.NodeID, "Authorization": "Bearer " + before.Token}); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	if rec := call(g.ConsoleHandler(), "PUT", "/node-api/profile", nodeProfile{"evil"}, map[string]string{"X-Node-ID": before.NodeID, "Authorization": "Bearer wrong"}); rec.Code != 401 {
		t.Fatal(rec.Code)
	}
	// Authority write failure must not be disguised as a locally successful rename.
	if err := g.store.update(func(d *DiskState) error { d.Nodes = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if rec := call(m.Handler(), "PUT", "/api/profile", nodeProfile{"unauthorized"}, headers); rec.Code != 409 {
		t.Fatal(rec.Code)
	}
	if m.snapshot().Name != want.Name {
		t.Fatal("revoked node renamed locally")
	}
	data, _ := os.ReadFile(m.config.StatePath)
	var saved clientIdentity
	json.Unmarshal(data, &saved)
	if !bytes.Equal(saved.IdentityKey, before.IdentityKey) {
		t.Fatal("key rotated")
	}
}
func TestUnjoinedNodeRenameAndForget(t *testing.T) {
	m := managerFixture(t)
	headers := clientLogin(t, m)
	if rec := call(m.Handler(), "PUT", "/api/profile", nodeProfile{"bad\nname"}, headers); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	if rec := call(m.Handler(), "PUT", "/api/profile", nodeProfile{"my-node"}, headers); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if rec := call(m.Handler(), "POST", "/api/forget", map[string]any{}, headers); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if m.snapshot().Name != "my-node" {
		t.Fatal("forget erased local name")
	}
}

func TestAccountRemainsLocalWhileRenameNeedsQuorum(t *testing.T) {
	_, gs, servers, stop := replicatedCoordinators(t)
	g := gs[0]
	m := managerFixture(t)
	headers := clientLogin(t, m)
	if rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[0].URL, "code": mintInvite(t, g), "name": "original"}, headers); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	cookie, csrf := login(t, g)
	admin := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	stop(1)
	stop(2)
	deadline := time.Now().Add(8 * time.Second)
	for g.cluster.Quorum() == nil && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if g.cluster.Quorum() == nil {
		t.Fatal("quorum did not fail")
	}
	if rec := call(g.ConsoleHandler(), "PUT", "/api/account", map[string]string{"username": "local-admin", "current_password": "test-password", "password": "new-local-password"}, admin); rec.Code != 200 {
		t.Fatal("local account depends on quorum", rec.Code, rec.Body.String())
	}
	if rec := call(m.Handler(), "PUT", "/api/profile", nodeProfile{"must-not-commit"}, headers); rec.Code == 200 {
		t.Fatal("rename committed without quorum")
	}
	if m.snapshot().Name != "original" {
		t.Fatal("rename silently became local")
	}
}

// Discovery also acquires joinMu to persist coordinator selection. An active-
// active node must finish discovery before entering the rename transaction.
func TestActiveActiveNodeRenameWithDiscovery(t *testing.T) {
	ctx, gs, servers, _ := replicatedCoordinators(t)
	m := managerFixture(t)
	headers := clientLogin(t, m)
	rec := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": servers[0].URL, "code": mintInvite(t, gs[0]), "name": "original"}, headers)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	m.selectCoordinator(ctx, m.snapshot(), m.generation)
	before := m.snapshot()
	if !before.ActiveActive {
		t.Fatal("active-active discovery not exercised")
	}
	complete := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		complete <- call(m.Handler(), "PUT", "/api/profile", nodeProfile{"replicated rename"}, headers)
	}()
	select {
	case rec = <-complete:
		if rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rename blocked coordinator discovery")
	}
	waitFor(t, func() bool {
		for _, g := range gs {
			found := false
			for _, n := range g.store.snapshot().Nodes {
				if n.ID == before.NodeID && n.Name == "replicated rename" {
					found = true
				}
			}
			if !found {
				return false
			}
		}
		return true
	})
	after := m.snapshot()
	if after.NodeID != before.NodeID || after.Token != before.Token || !bytes.Equal(after.IdentityKey, before.IdentityKey) {
		t.Fatal("rename changed identity")
	}
}
