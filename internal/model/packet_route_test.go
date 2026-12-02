package model

import "testing"

func TestPacketPathsRejectLoopsAndSubstitution(t *testing.T) {
	for _, paths := range [][][]string{{{"a", "b", "c"}}, {{"a", "b", "d", "c"}, {"a", "e", "c"}}} {
		if err := ValidatePacketPaths(paths, "a", "c"); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range [][]string{{"a", "c"}, {"a", "b", "a", "c"}, {"a", "b", "b", "c"}, {"b", "a", "c"}, {"a", "b", "d"}, {"a", "", "c"}, {"a", "b", "d", "e", "f", "g", "h", "i", "c"}} {
		if ValidatePacketPaths([][]string{path}, "a", "c") == nil {
			t.Fatal("invalid vector accepted", path)
		}
	}
	g := AccessGrant{Consumer: "a", Provider: "c", PacketPaths: [][]string{{"a", "b", "c"}}}
	if _, e := PacketPath(g, Digest([]string{"a", "d", "c"})); e == nil {
		t.Fatal("unapproved router")
	}
	p, e := PacketPath(g, Digest(g.PacketPaths[0]))
	if e != nil {
		t.Fatal(e)
	}
	p[1] = "d"
	if g.PacketPaths[0][1] != "b" {
		t.Fatal("mutable authorization")
	}
	if !PacketParticipant(g, "b") || PacketParticipant(g, "d") {
		t.Fatal("wrong participants")
	}
}
