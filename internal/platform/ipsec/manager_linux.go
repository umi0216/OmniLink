//go:build linux

package ipsec

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

type Manager struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	closed   bool
	sessions map[*Session]struct{}
	workers  sync.WaitGroup
}

var kernelCheckOnce sync.Once
var kernelSupportsXFRM bool

// Test the actual kernel in a disposable namespace. Dependency installation
// alone does not imply XFRM support (for example a restricted WSL kernel).
func kernelAvailable() bool {
	kernelCheckOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "ip", "link", "add", "ol-probe", "type", "xfrm", "if_id", "42")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		cmd.WaitDelay = time.Second
		kernelSupportsXFRM = cmd.Run() == nil
	})
	return kernelSupportsXFRM
}
func Available() bool {
	if os.Geteuid() != 0 {
		return false
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if unix.Capget(&header, &caps[0]) != nil {
		return false
	}
	for _, capability := range []uint{unix.CAP_SYS_ADMIN, unix.CAP_NET_ADMIN, unix.CAP_NET_RAW} {
		if caps[capability/32].Effective&(1<<(capability%32)) == 0 {
			return false
		}
	}
	for _, path := range []string{"/usr/lib/ipsec/charon", "/etc/strongswan.conf", "/etc/swanctl", "/dev/net/tun"} {
		if _, e := os.Stat(path); e != nil {
			return false
		}
	}
	for _, name := range []string{"ip", "swanctl"} {
		if _, e := exec.LookPath(name); e != nil {
			return false
		}
	}
	return kernelAvailable()
}
func NewManager(parent context.Context) *Manager {
	ctx, cancel := context.WithCancel(parent)
	return &Manager{ctx: ctx, cancel: cancel, sessions: map[*Session]struct{}{}}
}
func (m *Manager) Start(spec Spec, until time.Time) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil {
		return nil, errors.New("IPsec manager closed")
	}
	if !Available() {
		return nil, errors.New("IPsec worker dependencies unavailable")
	}
	if len(m.sessions) >= MaxSessions {
		return nil, errors.New("IPsec session capacity reached")
	}
	s, e := startSession(m.ctx, spec, until)
	if e != nil {
		return nil, e
	}
	m.sessions[s] = struct{}{}
	m.workers.Add(1)
	go func() { defer m.workers.Done(); <-s.Done(); m.mu.Lock(); delete(m.sessions, s); m.mu.Unlock() }()
	return s, nil
}
func (m *Manager) Count() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.sessions) }
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.cancel()
	all := make([]*Session, 0, len(m.sessions))
	for s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		s.Close()
	}
	m.workers.Wait()
}
