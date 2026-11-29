package discovery

import (
	"testing"
	"time"
)

func TestPresenceReplayAndForwardingDoNotExtendTTL(t *testing.T) {
	now := time.Now()
	d := New[string](20 * time.Second)
	b := Batch[string]{Boot: now, Sequence: 1, Until: now.Add(time.Minute), Nodes: map[string]Record[string]{"node": {Report: "service", Seen: now}}}
	if err := d.Accept("coordinator", b, now); err != nil {
		t.Fatal(err)
	}
	if err := d.Accept("coordinator", b, now.Add(time.Second)); err == nil {
		t.Fatal("duplicate sequence accepted")
	}
	b.Sequence++
	if err := d.Accept("coordinator", b, now.Add(19*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(d.Sources("node", now.Add(21*time.Second))) != 0 {
		t.Fatal("resending an old observation extended its TTL")
	}
	b.Boot = now.Add(-time.Second)
	b.Sequence++
	if err := d.Accept("coordinator", b, now.Add(19*time.Second)); err == nil {
		t.Fatal("old process epoch overwrote current state")
	}
}
