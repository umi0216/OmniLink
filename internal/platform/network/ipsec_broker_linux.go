//go:build linux

package network

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"stunturn/internal/platform/ipsec"
	"sync"
	"time"
)

// RunIPsecManager is a separately sandboxed optional Network Manager broker.
// The existing route/firewall helper retains its original capability boundary.
func RunIPsecManager(ctx context.Context, c IPsecManagerConfig) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(c.Socket) {
		return errors.New("IPsec broker requires root and an absolute socket")
	}
	// An unsupported kernel is a capability state, not a daemon failure.
	// Keep /status available; Manager.Start still rejects unsupported execution.
	dir := filepath.Dir(c.Socket)
	if e := os.Mkdir(dir, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	var st unix.Stat_t
	if e := unix.Lstat(dir, &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0777 != 0700 {
		return errors.New("IPsec socket directory must be root-owned 0700")
	}
	// Lock before replacing a stale socket, including when there are no sessions.
	lock, e := os.OpenFile(filepath.Join(dir, "broker.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return errors.New("IPsec broker already running")
	}
	if info, e := os.Lstat(c.Socket); e == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("IPsec socket path is not a socket")
		}
		probe, e := net.DialTimeout("unix", c.Socket, time.Second)
		if e == nil {
			probe.Close()
			return errors.New("IPsec socket occupied")
		}
		if e = os.Remove(c.Socket); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"})
	if e != nil {
		return e
	}
	defer listener.Close()
	defer os.Remove(c.Socket)
	if e = os.Chmod(c.Socket, 0600); e != nil {
		return e
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	manager := ipsec.NewManager(run)
	defer manager.Close()
	var handlers sync.WaitGroup
	server := &http.Server{Handler: ipsec.Handler(run, manager, &handlers), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	done := make(chan error, 1)
	go func() { done <- server.Serve(credentialListener{listener, 0}) }()
	select {
	case e = <-done:
		_ = server.Close()
		cancel()
		manager.Close()
		handlers.Wait()
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	case <-ctx.Done():
	}
	cancel()
	_ = server.Close()
	manager.Close()
	handlers.Wait()
	e = <-done
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
