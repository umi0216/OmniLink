package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyClusterPreferenceIsAnApplicationPolicy(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		name := "legacy"
		if explicit {
			name = "explicit-independent"
		}
		t.Run(name, func(t *testing.T) {
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			store, err := openStore(filepath.Join(dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			c := ClusterConfig{ID: "controller", Network: "legacy-policy-test", Directory: filepath.Join(dir, "raft"), Peers: []ClusterPeer{{ID: "controller", PublicKey: base64.RawURLEncoding.EncodeToString(pub), ControlURL: "https://console.example.com", ControlPin: strings.Repeat("0", 64)}}}
			if explicit {
				c.LeaderPreference = []string{}
			}
			n, err := newNodeCluster(context.Background(), c, key, store)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			got := n.Configuration().LeaderPreference
			if explicit && len(got) != 0 || !explicit && (len(got) != 1 || got[0] != "controller") {
				t.Fatalf("preference: %v", got)
			}
		})
	}
}

func TestAuthorityStorePreservesLegacyStateAndRejectsCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"rules":[],"certificates":[{"domain":"example.com","status":"issuing"}],"events":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := s.snapshot().Certificates[0]; c.Status != "interrupted" || c.Method != "http01" {
		t.Fatal("legacy normalization lost", c)
	}
	if err := s.update(func(d *DiskState) error { audit(d, "test", "persisted"); return nil }); err != nil {
		t.Fatal(err)
	}
	s, err = openStore(path)
	if err != nil || len(s.snapshot().Events) != 1 {
		t.Fatal("state did not survive restart", err)
	}
	for _, bad := range []string{"", `{"rules":`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := openStore(path); err == nil {
			t.Fatal("corrupt state silently replaced")
		}
	}
}

func TestExplicitCertificateOwnerMigration(t *testing.T) {
	for _, id := range []string{"owner", "replica"} {
		t.Run(id, func(t *testing.T) {
			store, err := openStore(filepath.Join(t.TempDir(), "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = store.update(func(d *DiskState) error {
				d.Certificates = []Certificate{{Domain: "example.com", Status: "issued", Installed: true}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			_, key, _ := ed25519.GenerateKey(nil)
			p, err := newNodePlane(PlaneConfig{ID: id, Network: "certificate-migration-test", Mode: "local", LegacyCertificateOwner: "owner"}, key, store, nil, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			if err = p.assignLegacyOwners(); err != nil {
				t.Fatal(err)
			}
			cert := store.snapshot().Certificates[0]
			if cert.OwnerID != "owner" || cert.Installed != (id == "owner") {
				t.Fatal("certificate ownership/installation changed incorrectly", cert)
			}
			if store.authority.Snapshot().Certificates[0].Installed {
				t.Fatal("execution state replicated")
			}
		})
	}
}
