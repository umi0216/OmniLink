package observability

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLogsPersistenceRedactionPagination(t *testing.T) {
	s := &Store{}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := s.Open(dir); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 5; i++ {
		s.Add(Record{Kind: "runtime", Level: "WARN", Message: fmt.Sprintf("item %d password=private https://example.test/x?token=hidden", i)})
	}
	p := s.Query("runtime", "WARN", "item", 0, 2)
	if len(p.Rows) != 2 || p.Next != 4 || p.Rows[0].ID != 5 {
		t.Fatalf("page: %+v", p)
	}
	second := s.Query("runtime", "WARN", "item", p.Next, 2)
	if len(second.Rows) != 2 || second.Rows[0].ID != 3 {
		t.Fatal(second)
	}
	if strings.Contains(p.Rows[0].Message, "private") || strings.Contains(p.Rows[0].Message, "hidden") {
		t.Fatal("secret leaked")
	}
	if e := s.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	next := &Store{}
	if e := next.Open(dir); e != nil {
		t.Fatal(e)
	}
	defer next.Close(context.Background())
	if p := next.Query("runtime", "", "", 0, 100); len(p.Rows) != 5 || p.Rows[0].ID != 5 {
		t.Fatal(p)
	}
	next.Add(Record{Kind: "runtime", Message: "after restart"})
	if p := next.Query("runtime", "", "", 0, 1); p.Rows[0].ID != 6 {
		t.Fatal(p)
	}
}
func TestLogsBoundedConcurrentAndDiskFailure(t *testing.T) {
	s := &Store{}
	var wg sync.WaitGroup
	for n := 0; n < 8; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				s.Add(Record{Kind: "access", Path: "/foo?secret=bar"})
				s.Query("access", "", "", 0, 1)
			}
		}()
	}
	wg.Wait()
	if len(s.rows) != maxRecords || s.next != 8000 {
		t.Fatalf("bound: %d %d", len(s.rows), s.next)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	disk := &Store{}
	if e := disk.Open(dir); e != nil {
		t.Fatal(e)
	}
	// Opening a directory as the log file fails without affecting request memory.
	if e := os.Mkdir(filepath.Join(dir, "events.jsonl"), 0700); e != nil {
		t.Fatal(e)
	}
	disk.Add(Record{Kind: "access", Status: 200})
	disk.Close(context.Background())
	p := disk.Query("access", "", "", 0, 100)
	if len(p.Rows) != 1 || p.Error == "" {
		t.Fatal(p)
	}
}
func TestLogsRotation(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	s := &Store{}
	if e := s.Open(dir); e != nil {
		t.Fatal(e)
	}
	// Single writer, deterministically exercise each rotation without racing IO.
	for n := 0; n < 6; n++ {
		s.size = maxBytes
		s.appendFile(Record{ID: uint64(n + 1), Kind: "runtime", Message: "rotate"})
	}
	s.Close(context.Background())
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 4 {
		t.Fatalf("rotation: %v %d", e, len(entries))
	}
	for _, entry := range entries {
		info, e := entry.Info()
		if e != nil || info.Size() > maxBytes || info.Mode().Perm() != 0600 {
			t.Fatal("unbounded or public log file")
		}
	}
}
func TestAccessAndRuntimeCapture(t *testing.T) {
	previous := Local
	Local = &Store{}
	defer func() { Local = previous }()
	req := httptest.NewRequest("GET", "https://example.test/path?password=hidden", nil)
	req.RemoteAddr = "192.0.2.2:1234"
	req.Header.Set("X-Forwarded-For", "attacker")
	req.Header.Set("Authorization", "secret")
	response := httptest.NewRecorder()
	w, finish := Access(response, req, "svc", "")
	w.WriteHeader(403)
	io.WriteString(w, "denied")
	finish()
	p := Local.Query("access", "", "", 0, 10)
	r := p.Rows[0]
	if r.Source != "192.0.2.2" || r.Status != 403 || r.Bytes != 6 || r.Path != "/path" {
		t.Fatal(r)
	}
	h := &HandlerWrapper{Next: slog.NewJSONHandler(io.Discard, nil), Store: Local}
	logger := slog.New(h).With("password", "private")
	logger.Warn("failed", "error", "token=secret", "body", "private")
	r = Local.Query("runtime", "WARN", "", 0, 10).Rows[0]
	if strings.Contains(r.Message, "secret") || strings.Contains(r.Message, "private") {
		t.Fatal(r)
	}
	// ResponseController must still discover streaming support.
	if e := http.NewResponseController(w).Flush(); e != nil {
		t.Fatal(e)
	}
}
