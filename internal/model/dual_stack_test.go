package model

import "testing"

func TestExplicitServiceFamiliesDoNotExpandOldDeclarations(t *testing.T) {
	s := Service{ID: "exit", Name: "exit", Kind: "network-exit", Hosts: []string{"*"}, Enabled: true}
	old, err := NormalizeLegacyService("n", "a", s)
	if err != nil || len(old.Exit.Families) != 1 || old.Exit.Families[0] != "ipv4" {
		t.Fatal(old, err)
	}
	oldDigest := Digest(s)
	s.Families = []string{"ipv4", "ipv6"}
	dual, err := NormalizeLegacyService("n", "a", s)
	if err != nil || len(dual.Exit.Families) != 2 || Digest(s) == oldDigest {
		t.Fatal("new authority revision required", err)
	}
	for _, fs := range [][]string{{"ipv6", "ipv6"}, {"ipv5"}, {""}} {
		s.Families = fs
		if _, err := NormalizeLegacyService("n", "a", s); err == nil {
			t.Fatal("invalid family declaration", fs)
		}
	}
	s.Kind = "tcp"
	s.Target = "127.0.0.1:80"
	s.Hosts = nil
	s.Families = []string{"ipv6"}
	if _, err := NormalizeLegacyService("n", "a", s); err == nil {
		t.Fatal("port service acquired exit family scope")
	}
}
