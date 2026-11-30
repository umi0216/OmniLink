package ipsec

import (
	"strings"
	"testing"
)

func testSpec() Spec {
	return Spec{LocalID: strings.Repeat("a", 64), RemoteID: strings.Repeat("b", 64), Secret: strings.Repeat("c", 64), LocalPrefixes: []string{"10.42.1.0/24", "fd42:1::/64"}, RemotePrefixes: []string{"10.42.2.0/24", "fd42:2::/64"}}
}
func TestSpecRejectsWidenedOrInjectedConfiguration(t *testing.T) {
	for _, change := range []func(*Spec){func(s *Spec) { s.Secret = "x\n}\n" }, func(s *Spec) { s.RemoteID = s.LocalID }, func(s *Spec) { s.RemotePrefixes = []string{"10.42.1.0/24"} }, func(s *Spec) { s.LocalPrefixes = []string{"0.0.0.0/0"} }, func(s *Spec) { s.LocalPrefixes = nil }, func(s *Spec) { s.RemotePrefixes = []string{"10.42.2.5/24"} }} {
		s := testSpec()
		change(&s)
		if _, e := connectionConfig(s); e == nil {
			t.Fatal("invalid scope/config accepted")
		}
	}
	s := testSpec()
	c, e := connectionConfig(s)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"version = 2", "if_id_in = 42", "local_port = 4500", "remote_port = 14500", "10.42.1.0/24,fd42:1::/64", "secret = 0x" + s.Secret} {
		if !strings.Contains(c, v) {
			t.Fatal("missing safe config", v)
		}
	}
}
