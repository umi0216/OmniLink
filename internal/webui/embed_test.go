package webui

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedPagesResolveTheirAssets(t *testing.T) {
	files := Files()
	for _, page := range []string{"index.html", "client.html"} {
		body, err := fs.ReadFile(files, page)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range regexp.MustCompile(`(?:src|href)="(/[^"#]+)"`).FindAllSubmatch(body, -1) {
			name := strings.TrimPrefix(string(match[1]), "/")
			if _, err := fs.ReadFile(files, name); err != nil {
				t.Errorf("%s references missing %s: %v", page, name, err)
			}
		}
	}
	for name, target := range aliases {
		old, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		current, err := fs.ReadFile(files, target)
		if err != nil || string(old) != string(current) {
			t.Fatalf("legacy asset mismatch: %s", name)
		}
	}
	if _, err := fs.ReadFile(files, "../go.mod"); err == nil {
		t.Fatal("asset filesystem escaped root")
	}
}
