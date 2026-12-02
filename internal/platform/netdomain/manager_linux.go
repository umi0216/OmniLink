//go:build linux

package netdomain

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"stunturn/internal/httpx"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"sync"
	"time"
)

type managedWorker struct {
	mu      sync.Mutex
	ref     netns.Ref
	process *Process
	removed bool
}
type domainManager struct {
	ctx      context.Context
	config   ManagerConfig
	registry *netns.Registry
	mu       sync.Mutex
	workers  map[string]*managedWorker
	closing  bool
}

func (m *domainManager) entry(ref netns.Ref) (*managedWorker, error) {
	if ref.Validate() != nil {
		return nil, errors.New("invalid namespace reference")
	}
	f, err := m.registry.Namespace(ref)
	if err != nil {
		return nil, err
	}
	f.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closing || m.ctx.Err() != nil {
		return nil, errors.New("namespace manager stopping")
	}
	key := ref.Scope.Key() + ":" + ref.Generation
	if entry := m.workers[key]; entry != nil {
		return entry, nil
	}
	if len(m.workers) >= 16 {
		return nil, errors.New("namespace worker capacity reached")
	}
	entry := &managedWorker{ref: ref}
	m.workers[key] = entry
	return entry, nil
}
func (m *domainManager) start(e *managedWorker) (*Process, error) {
	if e.removed || m.ctx.Err() != nil {
		return nil, errors.New("namespace removed or stopping")
	}
	f, err := m.registry.Namespace(e.ref)
	if err != nil {
		return nil, err
	}
	f.Close()
	if e.process != nil {
		select {
		case <-e.process.Done():
			e.process.Close()
			e.process = nil
		default:
			return e.process, nil
		}
	}
	c := WorkerConfig{Reference: e.ref, StateDirectory: filepath.Join(m.config.StateDirectory, "transactions", e.ref.Scope.Key(), e.ref.Generation), ConfirmSeconds: m.config.ConfirmSeconds}
	p, err := StartWorker(m.ctx, m.registry, c, filepath.Join(filepath.Dir(m.config.Socket), "workers"))
	if err != nil {
		return nil, err
	}
	e.process = p
	return p, nil
}
func (m *domainManager) close() {
	m.mu.Lock()
	m.closing = true
	entries := make([]*managedWorker, 0, len(m.workers))
	for _, e := range m.workers {
		entries = append(entries, e)
	}
	m.mu.Unlock()
	for _, e := range entries {
		e.mu.Lock()
		if e.process != nil {
			e.process.Close()
		}
		e.removed = true
		e.mu.Unlock()
	}
}
func (m *domainManager) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /domains", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, 200, map[string]any{"available": true, "domains": m.registry.Entries(), "maximum": 16})
	})
	mux.HandleFunc("POST /domains/create", func(w http.ResponseWriter, r *http.Request) {
		var scope netns.Scope
		if err := httpx.Decode(w, r, &scope); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if len(scope.Domain) > 123 || m.ctx.Err() != nil {
			http.Error(w, "domain invalid or manager stopping", 409)
			return
		}
		ref, err := m.registry.Create(r.Context(), scope)
		if err != nil {
			httpx.Error(w, 409, err)
			return
		}
		e, err := m.entry(ref)
		if err == nil {
			e.mu.Lock()
			_, err = m.start(e)
			e.mu.Unlock()
		}
		if err != nil {
			httpx.Reply(w, 409, map[string]any{"reference": ref, "error": err.Error()})
			return
		}
		httpx.Reply(w, 200, ref)
	})
	mux.HandleFunc("POST /domains/remove", func(w http.ResponseWriter, r *http.Request) {
		var ref netns.Ref
		if err := httpx.Decode(w, r, &ref); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		// Removal journals its intent after the worker has stopped and all
		// transactions are gone. Resume that stage without requiring a live pin
		// or recreating a worker in a half-removed namespace.
		for _, entry := range m.registry.Entries() {
			if entry.Reference == ref && entry.Phase == "removing" {
				m.mu.Lock()
				e := m.workers[ref.Scope.Key()+":"+ref.Generation]
				m.mu.Unlock()
				if e != nil {
					e.mu.Lock()
					defer e.mu.Unlock()
				}
				if err := m.registry.Remove(ref); err != nil {
					httpx.Error(w, 409, err)
					return
				}
				if e != nil {
					e.removed = true
				}
				m.mu.Lock()
				delete(m.workers, ref.Scope.Key()+":"+ref.Generation)
				m.mu.Unlock()
				httpx.Reply(w, 200, map[string]bool{"ok": true})
				return
			}
		}
		e, err := m.entry(ref)
		if err != nil {
			httpx.Error(w, 409, err)
			return
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		p, err := m.start(e)
		if err != nil {
			httpx.Error(w, 409, err)
			return
		}
		var status struct {
			Transactions []network.Status `json:"transactions"`
		}
		if err = p.Client.Call(r.Context(), "status", nil, &status); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		if len(status.Transactions) != 0 {
			http.Error(w, "withdraw namespace transactions before removal", 409)
			return
		}
		p.Close()
		e.process = nil
		if err = m.registry.Remove(ref); err != nil {
			httpx.Error(w, 409, err)
			return
		}
		e.removed = true
		m.mu.Lock()
		delete(m.workers, ref.Scope.Key()+":"+ref.Generation)
		m.mu.Unlock()
		httpx.Reply(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("/domains/{scope}/{generation}/{action}", func(w http.ResponseWriter, r *http.Request) {
		action := r.PathValue("action")
		allowed := r.Method == "GET" && (action == "status" || action == "firewall" || action == "packets") || r.Method == "POST" && (action == "plan" || action == "apply" || action == "confirm" || action == "lease" || action == "recover" || action == "dns")
		if !allowed || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		key, generation := r.PathValue("scope"), r.PathValue("generation")
		if r.Header.Get(ScopeHeader) != key || r.Header.Get(GenerationHeader) != generation {
			http.Error(w, "namespace reference mismatch", 409)
			return
		}
		var ref netns.Ref
		for _, entry := range m.registry.Entries() {
			if entry.Reference.Scope.Key() == key && entry.Reference.Generation == generation {
				ref = entry.Reference
				break
			}
		}
		e, err := m.entry(ref)
		if err != nil {
			httpx.Error(w, 409, err)
			return
		}
		e.mu.Lock()
		p, err := m.start(e)
		if err != nil {
			e.mu.Unlock()
			httpx.Error(w, 409, err)
			return
		}
		// Management changes serialize with deletion. Packet connections have no
		// right to mutate resources and are closed when their worker is removed.
		if action == "packets" {
			e.mu.Unlock()
		} else {
			defer e.mu.Unlock()
		}
		transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", p.Client.Socket)
		}, ResponseHeaderTimeout: 35 * time.Second}
		defer transport.CloseIdleConnections()
		proxy := &httputil.ReverseProxy{Transport: transport, Rewrite: func(out *httputil.ProxyRequest) {
			out.Out.URL.Scheme = "http"
			out.Out.URL.Host = "domain-worker"
			out.Out.URL.Path = "/" + action
			out.Out.URL.RawPath = ""
			out.Out.Host = "domain-worker"
			out.Out.Header.Del("Cookie")
			out.Out.Header.Del("Authorization")
		}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "namespace worker unavailable", 503)
		}}
		proxy.ServeHTTP(w, r)
	})
	return mux
}

type rootListener struct{ *net.UnixListener }

func (l rootListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := c.SyscallConn()
		var cred *unix.Ucred
		var credentialError error
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				cred, credentialError = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
			})
		}
		if err == nil && credentialError == nil && cred != nil && cred.Uid == 0 {
			return c, nil
		}
		c.Close()
	}
}

func RunManager(ctx context.Context, c ManagerConfig) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(c.Socket) || !filepath.IsAbs(c.StateDirectory) || c.ConfirmSeconds < 10 || c.ConfirmSeconds > 600 {
		return errors.New("invalid root namespace manager configuration")
	}
	// Persistent pins must live in the same mount namespace as PID 1. A
	// PrivateMounts/ProtectSystem-style transient unit would lose them on stop.
	self, err := os.Stat("/proc/self/ns/mnt")
	if err != nil {
		return err
	}
	init, err := os.Stat("/proc/1/ns/mnt")
	if err != nil {
		return fmt.Errorf("cannot verify persistent host mount namespace: %w", err)
	}
	if !os.SameFile(self, init) {
		return errors.New("namespace manager requires a persistent host mount namespace")
	}
	for _, path := range []string{c.StateDirectory, filepath.Dir(c.Socket)} {
		if err = os.MkdirAll(path, 0700); err != nil {
			return err
		}
		var st unix.Stat_t
		if err = unix.Lstat(path, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0777 != 0700 {
			return errors.New("namespace manager directories must be root-owned 0700")
		}
	}
	registry, err := netns.Open(filepath.Join(c.StateDirectory, "pins"))
	if err != nil {
		return err
	}
	defer registry.Close()
	if info, err := os.Lstat(c.Socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("namespace socket path occupied")
		}
		probe, e := net.DialTimeout("unix", c.Socket, time.Second)
		if e == nil {
			probe.Close()
			return errors.New("namespace manager already listening")
		}
		if e = os.Remove(c.Socket); e != nil {
			return e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer l.Close()
	if err = os.Chmod(c.Socket, 0600); err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	m := &domainManager{ctx: run, config: c, registry: registry, workers: map[string]*managedWorker{}}
	defer m.close()
	server := httpx.Server("", m.handler())
	server.ReadTimeout = 30 * time.Second
	server.WriteTimeout = 40 * time.Second
	done := make(chan error, 1)
	go func() { done <- server.Serve(rootListener{l}) }()
	select {
	case <-ctx.Done():
		cancel()
		server.Close()
		err = <-done
	case err = <-done:
		cancel()
		server.Close()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("namespace manager: %w", err)
	}
	return nil
}
