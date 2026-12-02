//go:build linux

package netdomain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"golang.org/x/sys/unix"
	"stunturn/internal/httpx"
	"stunturn/internal/platform/network"
	"stunturn/internal/platform/tun"
	"stunturn/internal/transport/packet"
)

// scopedDriver inherits the existing recovery, lease and exact ownership
// checks. Its extra restriction applies both to new plans and journal replay.
type scopedDriver struct {
	*network.Linux
	owner network.Owner
}

func (d *scopedDriver) Validate(r network.Request) error {
	if r.Owner != d.owner || !r.Mesh || !r.KernelGuard || r.Selection != nil || r.Capture != nil {
		return errors.New("isolated worker requires its own guarded Mesh intent")
	}
	tuns := 0
	for _, resource := range r.Resources {
		switch resource.Kind {
		case network.TUN:
			tuns++
			var spec network.InterfaceSpec
			if json.Unmarshal(resource.Spec, &spec) != nil || spec.Forward {
				return errors.New("isolated Mesh does not imply transit forwarding")
			}
		case network.Firewall:
			guard, err := network.DecodeGuard(resource)
			if err != nil {
				return err
			}
			for _, p := range append(network.GuardPolicies(guard), guard) {
				if p.Frame != nil || p.Capture != nil || p.PublicOnly || p.Forwarding != nil && *p.Forwarding {
					return errors.New("unsupported isolated Mesh firewall policy")
				}
			}
		case network.Route, network.Rule:
		default:
			return errors.New("resource requires a separate explicit namespace capability")
		}
	}
	if tuns != 1 {
		return errors.New("isolated Mesh requires exactly one TUN")
	}
	return d.Linux.Validate(r)
}
func (d *scopedDriver) Capabilities(ctx context.Context) []network.Capability {
	var out []network.Capability
	for _, c := range d.Linux.Capabilities(ctx) {
		if c.Kind == network.TUN || c.Kind == network.Route || c.Kind == network.Rule || c.Kind == network.Firewall {
			out = append(out, c)
		}
	}
	return out
}

type worker struct {
	ctx     context.Context
	config  WorkerConfig
	owner   network.Owner
	manager *network.Transactions
	driver  *scopedDriver
	// Serializes transaction changes and endpoint attachment. No recovery can
	// remove a TUN while a packet endpoint is still using it.
	ops        sync.Mutex
	attachment *attachment
	dns        *dnsInstance
	lease      network.GuardLease
	handlers   sync.WaitGroup
	closing    bool
}
type attachment struct {
	request  AttachRequest
	endpoint packet.Endpoint
	ws       *websocket.Conn
	cancel   context.CancelFunc
	done     chan struct{}
}

func (a *attachment) close() { a.cancel(); a.ws.CloseNow(); a.endpoint.Close() }
func (w *worker) stopAttached() {
	if w.attachment != nil {
		w.attachment.close()
		<-w.attachment.done
		w.attachment = nil
	}
}
func (w *worker) current(ref network.TransactionRef) (network.Status, error) {
	if ref.Owner != w.owner || ref.Transaction == "" {
		return network.Status{}, errors.New("foreign transaction")
	}
	s, err := w.manager.Status(w.ctx, ref.Owner)
	if err != nil {
		return s, err
	}
	if s.Transaction != ref.Transaction || s.Error != "" || s.Phase != "confirmed" && s.Phase != "pending" || s.ConfirmBefore != nil && !time.Now().Before(*s.ConfirmBefore) {
		return s, errors.New("namespace transaction is no longer active")
	}
	return s, nil
}
func (w *worker) handler() http.Handler {
	base := network.Handler(w.manager)
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get(ScopeHeader) != w.config.Reference.Scope.Key() || r.Header.Get(GenerationHeader) != w.config.Reference.Generation {
			http.Error(rw, "namespace reference changed", http.StatusConflict)
			return
		}
		if r.URL.RawQuery != "" {
			http.Error(rw, "query parameters denied", 400)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/packets" {
			w.servePackets(rw, r)
			return
		}
		if r.Method == "GET" && (r.URL.Path == "/status" || r.URL.Path == "/firewall") {
			base.ServeHTTP(rw, r)
			return
		}
		if r.Method != "POST" {
			http.NotFound(rw, r)
			return
		}
		w.ops.Lock()
		defer w.ops.Unlock()
		if w.closing {
			http.Error(rw, "namespace worker stopping", 503)
			return
		}
		switch r.URL.Path {
		case "/plan", "/apply", "/confirm":
			base.ServeHTTP(rw, r)
		case "/lease":
			var lease network.GuardLease
			if err := httpx.Decode(rw, r, &lease); err != nil {
				httpx.Error(rw, 400, err)
				return
			}
			if lease.Owner != w.owner {
				http.Error(rw, "foreign lease", 409)
				return
			}
			if err := w.manager.Renew(r.Context(), lease); err != nil {
				httpx.Error(rw, 409, err)
				return
			}
			// Store a monotonic deadline; a wall-clock change cannot extend it.
			if !lease.Until.IsZero() {
				now := time.Now()
				lease.Until = now.Add(lease.Until.Sub(now))
			}
			w.lease = lease
			if lease.Until.IsZero() {
				w.stopAttached()
				w.stopDNS()
			}
			httpx.Reply(rw, 200, map[string]bool{"ok": true})
		case "/recover":
			var ref network.TransactionRef
			if err := httpx.Decode(rw, r, &ref); err != nil {
				httpx.Error(rw, 400, err)
				return
			}
			s, err := w.manager.Status(r.Context(), ref.Owner)
			if err != nil || ref.Owner != w.owner || ref.Transaction == "" || ref.Transaction != s.Transaction {
				http.Error(rw, "foreign or stale recovery", 409)
				return
			}
			w.stopAttached()
			w.stopDNS()
			w.lease = network.GuardLease{}
			s, err = w.manager.Recover(r.Context(), ref.Owner, ref.Transaction)
			if err != nil {
				httpx.Reply(rw, 409, map[string]any{"error": err.Error(), "status": s})
				return
			}
			httpx.Reply(rw, 200, s)
		case "/dns":
			var req DNSUpdate
			if err := httpx.Decode(rw, r, &req); err != nil {
				httpx.Error(rw, 400, err)
				return
			}
			if err := w.updateDNS(req); err != nil {
				httpx.Error(rw, 409, err)
				return
			}
			httpx.Reply(rw, 200, map[string]bool{"ok": true})
		default:
			http.NotFound(rw, r)
		}
	})
}

func (w *worker) servePackets(rw http.ResponseWriter, r *http.Request) {
	w.ops.Lock()
	if w.closing {
		w.ops.Unlock()
		http.Error(rw, "namespace worker stopping", 503)
		return
	}
	w.handlers.Add(1)
	w.ops.Unlock()
	defer w.handlers.Done()
	ws, err := websocket.Accept(rw, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(65535)
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ws.CloseNow() })
	defer stop()
	setup, abort := context.WithTimeout(ctx, 3*time.Second)
	var req AttachRequest
	err = wsjson.Read(setup, ws, &req)
	abort()
	if err != nil {
		return
	}
	a, err := w.attach(ctx, req, ws, cancel)
	write, done := context.WithTimeout(ctx, 3*time.Second)
	state := AttachState{Accepted: err == nil}
	if err != nil {
		state.Error = err.Error()
	}
	writeErr := wsjson.Write(write, ws, state)
	done()
	if a == nil {
		return
	}
	defer close(a.done)
	defer a.close()
	if writeErr != nil {
		return
	}
	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		defer a.close()
		for {
			p, err := a.endpoint.ReadPacket()
			if err != nil || len(p) == 0 || len(p) > 65535 {
				return
			}
			bounded, stop := context.WithTimeout(ctx, 5*time.Second)
			err = ws.Write(bounded, websocket.MessageBinary, p)
			stop()
			if err != nil {
				return
			}
		}
	}()
	defer func() { a.close(); <-copyDone }()
	for {
		kind, p, err := ws.Read(ctx)
		if err != nil || kind != websocket.MessageBinary || len(p) < 20 || len(p) > 65535 {
			return
		}
		if p[0]>>4 != 4 && p[0]>>4 != 6 {
			return
		}
		if err = a.endpoint.WritePacket(p); err != nil {
			return
		}
	}
}
func (w *worker) attach(ctx context.Context, req AttachRequest, ws *websocket.Conn, cancel context.CancelFunc) (*attachment, error) {
	w.ops.Lock()
	defer w.ops.Unlock()
	if w.closing {
		return nil, errors.New("namespace worker stopping")
	}
	if w.attachment != nil {
		select {
		case <-w.attachment.done:
			w.attachment = nil
		default:
			return nil, errors.New("namespace TUN already attached")
		}
	}
	s, err := w.current(req.TransactionRef)
	if err != nil {
		return nil, err
	}
	found := false
	for _, res := range s.Owned {
		if err = w.driver.Verify(ctx, req.Owner, req.Transaction, res); err != nil {
			return nil, err
		}
		if res.Kind == network.TUN {
			var spec network.InterfaceSpec
			if json.Unmarshal(res.Spec, &spec) == nil && spec.Name == req.Interface {
				found = true
			}
		}
	}
	if !found {
		return nil, errors.New("TUN does not belong to namespace transaction")
	}
	ep, err := tun.Open(req.Interface)
	if err != nil {
		return nil, err
	}
	a := &attachment{request: req, endpoint: ep, ws: ws, cancel: cancel, done: make(chan struct{})}
	w.attachment = a
	return a, nil
}

// RunWorker is entered only by the fixed root broker via nsenter before exec.
// The three inherited descriptors are a verified namespace, the parent
// namespace, and a root-private Unix listener. No network TCP listener exists.
func RunWorker(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("namespace worker requires root")
	}
	var c WorkerConfig
	d := json.NewDecoder(io.LimitReader(os.Stdin, 8193))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("invalid namespace worker config")
	}
	owner, err := Owner(c.Reference)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(c.StateDirectory) || c.ConfirmSeconds < 10 || c.ConfirmSeconds > 600 {
		return errors.New("invalid namespace worker state config")
	}
	expected, parent := os.NewFile(3, "expected-namespace"), os.NewFile(4, "parent-namespace")
	driver, err := network.NewNamespaceLinux(expected, parent)
	expected.Close()
	parent.Close()
	if err != nil {
		return err
	}
	if err = driver.EnableKernelGuard(); err != nil {
		return err
	}
	// The fixed launcher drops capabilities before Go starts any threads. A
	// thread-local capset here would leave other runtime threads privileged.
	var caps [2]unix.CapUserData
	if err = unix.Capget(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &caps[0]); err != nil {
		return err
	}
	mask := uint32(1<<unix.CAP_NET_ADMIN | 1<<unix.CAP_NET_RAW)
	if caps[0].Permitted & ^mask != 0 || caps[1].Permitted != 0 {
		return errors.New("namespace worker capabilities were not narrowed before exec")
	}
	// Namespace-local loopback is the only bootstrap link; no host link moves.
	if err = loopbackUp(); err != nil {
		return err
	}
	scoped := &scopedDriver{Linux: driver, owner: owner}
	manager, err := network.Open(c.StateDirectory, scoped, time.Duration(c.ConfirmSeconds)*time.Second)
	if err != nil {
		return err
	}
	defer manager.Close()
	if err = manager.RestoreSafety(ctx); err != nil {
		return err
	}
	if err = manager.Reconcile(ctx, true); err != nil {
		return fmt.Errorf("namespace recovery: %w", err)
	}
	f := os.NewFile(5, "namespace-private-listener")
	listener, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	defer listener.Close()
	if _, ok := listener.(*net.UnixListener); !ok {
		return errors.New("namespace worker requires Unix listener")
	}
	wctx, cancel := context.WithCancel(ctx)
	w := &worker{ctx: wctx, config: c, owner: owner, manager: manager, driver: scoped}
	server := httpx.Server("", w.handler())
	server.ReadTimeout, server.WriteTimeout = 30*time.Second, 40*time.Second
	result := make(chan error, 1)
	go func() { result <- server.Serve(listener) }()
	defer func() {
		cancel()
		server.Close()
		w.ops.Lock()
		w.closing = true
		w.stopAttached()
		w.stopDNS()
		w.ops.Unlock()
		w.handlers.Wait()
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-result:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-tick.C:
			w.ops.Lock()
			if w.attachment != nil {
				if _, err := w.current(w.attachment.request.TransactionRef); err != nil {
					w.stopAttached()
					w.stopDNS()
				}
			}
			if !w.lease.Until.IsZero() && !time.Now().Before(w.lease.Until) {
				w.stopAttached()
				w.stopDNS()
				w.lease = network.GuardLease{}
			}
			bounded, stop := context.WithTimeout(ctx, 20*time.Second)
			_ = manager.Reconcile(bounded, false)
			stop()
			w.ops.Unlock()
		}
	}
}

func loopbackUp() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ip", "link", "set", "lo", "up").Run()
}
