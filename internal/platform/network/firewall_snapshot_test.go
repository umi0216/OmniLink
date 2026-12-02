package network

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"stunturn/internal/platform/system"
)

func TestFirewallSnapshotIsFixedReadOnlyCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	// This fake reader fails if callers manage to supply any additional command.
	script := "#!/bin/sh\n[ \"$#\" = 3 ] && [ \"$1\" = -j ] && [ \"$2\" = list ] && [ \"$3\" = ruleset ] || exit 1\nprintf '%s' '{\"nftables\":[]}'\n"
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	handler := Handler(nil) // Snapshot cannot touch a transaction/driver.
	for _, v := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/firewall", "", 200}, {"POST", "/firewall", "", 405}, {"DELETE", "/firewall", "", 405},
		{"GET", "/firewall?command=flush", "", 400}, {"GET", "/firewall", "flush ruleset", 400},
	} {
		r := httptest.NewRequest(v.method, v.path, strings.NewReader(v.body))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != v.status {
			t.Fatal(v, w.Code, w.Body.String())
		}
		if w.Code == 200 {
			var result system.Result
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || !result.Available {
				t.Fatal(w.Body.String())
			}
		}
	}
	if _, _, err := Forward(context.Background(), "/unused.sock", "POST", "firewall", nil); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatal("write action allowed", err)
	}
	for _, action := range []string{"firewall?command=flush", "firewall/flush", "../firewall"} {
		if _, _, err := Forward(context.Background(), "/unused.sock", "GET", action, nil); err == nil || !strings.Contains(err.Error(), "unsupported") {
			t.Fatal("unbounded action allowed", action, err)
		}
	}
}
