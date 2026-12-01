// Package observability records bounded local operational logs. It never stores
// request bodies, headers, cookies or URL queries. These logs grant no authority.
package observability

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRecords = 4000
const maxBytes = 2 << 20

type Record struct {
	ID         uint64    `json:"id"`
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	Level      string    `json:"level,omitempty"`
	Message    string    `json:"message,omitempty"`
	Source     string    `json:"source,omitempty"`
	Service    string    `json:"service,omitempty"`
	Method     string    `json:"method,omitempty"`
	Path       string    `json:"path,omitempty"`
	Status     int       `json:"status,omitempty"`
	Bytes      int64     `json:"bytes,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
}
type Store struct {
	mu        sync.Mutex
	rows      []Record
	next      uint64
	directory string
	size      int64
	err       string
	queue     chan Record
	done      chan struct{}
	closed    bool
	dropped   uint64
}

var Local = &Store{}
var secret = regexp.MustCompile(`(?i)(password|token|secret|authorization|cookie|private_key|access_key)[=:][^\s,;]+`)
var query = regexp.MustCompile(`\?[^\s]+`)

func clean(s string) string {
	s = query.ReplaceAllString(s, "?[redacted]")
	s = secret.ReplaceAllString(s, "[redacted]")
	s = strings.Map(func(r rune) rune {
		if r < 32 && r != '\t' {
			return ' '
		}
		return r
	}, s)
	if len(s) > 1024 {
		s = s[:1024]
	}
	return s
}
func (s *Store) Open(directory string) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if err != nil {
			s.err = err.Error()
			s.directory = ""
		}
	}()
	if s.directory != "" {
		return nil
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	info, e := os.Lstat(directory)
	if e != nil {
		return e
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("logs directory must be private")
	}
	if s.closed {
		return fmt.Errorf("log store is closed")
	}
	pending := append([]Record{}, s.rows...)
	s.rows = nil
	s.directory = directory
	for i := 3; i >= 0; i-- {
		name := filepath.Join(directory, "events.jsonl")
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		f, e := os.Open(name)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 4096), 16<<10)
		for scanner.Scan() {
			var r Record
			if json.Unmarshal(scanner.Bytes(), &r) == nil && r.ID > 0 {
				s.rows = append(s.rows, r)
				if r.ID > s.next {
					s.next = r.ID
				}
				if len(s.rows) > maxRecords {
					s.rows = s.rows[1:]
				}
			}
		}
		e = scanner.Err()
		f.Close()
		if e != nil {
			return e
		}
	}
	if info, e := os.Stat(filepath.Join(directory, "events.jsonl")); e == nil {
		s.size = info.Size()
	}
	s.queue = make(chan Record, 1024)
	s.done = make(chan struct{})
	for _, r := range pending {
		s.next++
		r.ID = s.next
		s.rows = append(s.rows, r)
	}
	if len(s.rows) > maxRecords {
		s.rows = s.rows[len(s.rows)-maxRecords:]
	}
	go func() {
		defer close(s.done)
		for r := range s.queue {
			s.appendFile(r)
		}
	}()
	return nil
}

// Close drains queued records during orderly shutdown. Slow or failed disk IO
// never blocks business requests; overflow remains visible as a dropped counter.
func (s *Store) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.queue == nil {
		s.mu.Unlock()
		return nil
	}
	if !s.closed {
		s.closed = true
		close(s.queue)
	}
	done := s.done
	s.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Store) Add(r Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	r.ID = s.next
	r.At = time.Now().UTC()
	r.Message = clean(r.Message)
	r.Source = clean(r.Source)
	r.Service = clean(r.Service)
	r.Path = clean(r.Path)
	r.Method = clean(r.Method)
	s.rows = append(s.rows, r)
	if len(s.rows) > maxRecords {
		s.rows = s.rows[len(s.rows)-maxRecords:]
	}
	if s.queue != nil && !s.closed {
		select {
		case s.queue <- r:
		default:
			s.dropped++
		}
	}
}
func (s *Store) setError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.err = err.Error()
	} else {
		s.err = ""
	}
}
func (s *Store) appendFile(r Record) {
	data, _ := json.Marshal(r)
	data = append(data, '\n')
	path := filepath.Join(s.directory, "events.jsonl")
	if s.size+int64(len(data)) > maxBytes {
		for i := 3; i >= 1; i-- {
			from := path
			if i > 1 {
				from += "." + strconv.Itoa(i-1)
			}
			if e := os.Rename(from, path+"."+strconv.Itoa(i)); e != nil && !os.IsNotExist(e) {
				s.setError(e)
				return
			}
		}
		s.size = 0
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		s.setError(e)
		return
	}
	n, e := f.Write(data)
	closeErr := f.Close()
	s.size += int64(n)
	if e != nil {
		s.setError(e)
	} else if closeErr != nil {
		s.setError(closeErr)
	} else {
		s.setError(nil)
	}
}

type Page struct {
	Rows       []Record `json:"rows"`
	Next       uint64   `json:"next"`
	Error      string   `json:"error,omitempty"`
	Persistent bool     `json:"persistent"`
	Retention  string   `json:"retention"`
	Dropped    uint64   `json:"dropped"`
}

func (s *Store) Query(kind, level, term string, before uint64, limit int) Page {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 500 {
		limit = 100
	}
	p := Page{Rows: []Record{}, Error: s.err, Dropped: s.dropped, Persistent: s.directory != "", Retention: "最多 4000 条可查询；磁盘 4 × 2 MiB 轮转"}
	term = strings.ToLower(term)
	for i := len(s.rows) - 1; i >= 0; i-- {
		r := s.rows[i]
		if before > 0 && r.ID >= before || kind != "" && r.Kind != kind || level != "" && r.Level != level {
			continue
		}
		b, _ := json.Marshal(r)
		if term != "" && !strings.Contains(strings.ToLower(string(b)), term) {
			continue
		}
		if len(p.Rows) == limit {
			p.Next = p.Rows[len(p.Rows)-1].ID
			break
		}
		p.Rows = append(p.Rows, r)
	}
	return p
}
func Handler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := q.Get("kind")
	if kind != "access" && kind != "runtime" {
		http.Error(w, "invalid log kind", 400)
		return
	}
	before, _ := strconv.ParseUint(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if len(q.Get("q")) > 256 {
		http.Error(w, "query too long", 400)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if q.Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="omnilink-logs.json"`)
	}
	json.NewEncoder(w).Encode(Local.Query(kind, q.Get("level"), q.Get("q"), before, limit))
}

type HandlerWrapper struct {
	Next  slog.Handler
	Store *Store
	attrs []slog.Attr
}

func (h *HandlerWrapper) Enabled(c context.Context, l slog.Level) bool { return h.Next.Enabled(c, l) }
func (h *HandlerWrapper) Handle(c context.Context, r slog.Record) error {
	message := r.Message
	attrs := append([]slog.Attr{}, h.attrs...)
	r.Attrs(func(a slog.Attr) bool { attrs = append(attrs, a); return true })
	for _, a := range attrs {
		if a.Key == "error" || a.Key == "node_id" || a.Key == "service" {
			message += " · " + a.Key + "=" + a.Value.String()
		}
	}
	h.Store.Add(Record{Kind: "runtime", Level: r.Level.String(), Message: message})
	return h.Next.Handle(c, r)
}
func (h *HandlerWrapper) WithAttrs(a []slog.Attr) slog.Handler {
	return &HandlerWrapper{Next: h.Next.WithAttrs(a), Store: h.Store, attrs: append(append([]slog.Attr{}, h.attrs...), a...)}
}
func (h *HandlerWrapper) WithGroup(g string) slog.Handler {
	return &HandlerWrapper{Next: h.Next.WithGroup(g), Store: h.Store, attrs: h.attrs}
}

type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, r, e := http.NewResponseController(w.ResponseWriter).Hijack()
	if e == nil {
		w.status = 101
	}
	return c, r, e
}
func (w *recorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *recorder) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != 101 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.status == 0 {
		w.status = code
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *recorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	n, e := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, e
}
func (w *recorder) Flush() {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}
func Access(w http.ResponseWriter, r *http.Request, service, source string) (http.ResponseWriter, func()) {
	start := time.Now()
	wrapped := &recorder{ResponseWriter: w}
	if source == "" {
		source = r.RemoteAddr
		if host, _, e := net.SplitHostPort(source); e == nil {
			source = host
		}
	}
	path := r.URL.EscapedPath()
	method := r.Method
	return wrapped, func() {
		status := wrapped.status
		if status == 0 {
			status = 200
		}
		Local.Add(Record{Kind: "access", Service: service, Source: source, Method: method, Path: path, Status: status, Bytes: wrapped.bytes, DurationMS: time.Since(start).Milliseconds()})
	}
}
