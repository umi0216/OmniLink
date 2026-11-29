package system

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestMissingReadersAreNotReportedAsEmptyConfiguration(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := Read(context.Background())
	if !s.ReadOnly {
		t.Fatal("snapshot must be read-only")
	}
	for _, r := range []Result{s.Routes4, s.Routes6, s.Rules4, s.Rules6, s.Firewall} {
		if r.Available || r.Error == "" || len(r.Data) != 0 {
			t.Fatal("missing reader disguised as empty configuration", r)
		}
	}
}
func TestOutputIsBounded(t *testing.T) {
	b := &boundedOutput{}
	if _, err := b.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("unbounded command output")
	}
	if _, err := io.Copy(&boundedOutput{}, strings.NewReader(strings.Repeat("x", (1<<20)+1))); err == nil {
		t.Fatal("io.Copy bypassed the output bound")
	}
}
