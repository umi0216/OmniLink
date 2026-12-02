//go:build linux

package netdomain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/platform/netns"
	"sync"
	"syscall"
	"time"
)

type Process struct {
	Client Client
	cmd    *exec.Cmd
	done   chan struct{}
	err    error
	close  sync.Once
	socket string
}

func (p *Process) Done() <-chan struct{} { return p.done }
func (p *Process) Close() error {
	p.close.Do(func() {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
		_ = os.Remove(p.socket)
		_ = os.Remove(filepath.Dir(p.socket))
	})
	return nil
}

// StartWorker uses only fixed program entries and inherited descriptors. The
// registry validates the pin immediately before obtaining its namespace FD.
// socketDirectory is broker-private, not a caller-provided resource field.
func StartWorker(ctx context.Context, registry *netns.Registry, c WorkerConfig, socketDirectory string) (*Process, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(socketDirectory) {
		return nil, errors.New("root-private worker socket directory required")
	}
	if _, err := Owner(c.Reference); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(socketDirectory, 0700); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(socketDirectory, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0777 != 0700 {
		return nil, errors.New("unsafe namespace worker socket directory")
	}
	// A random private path avoids unlinking a still-running predecessor. The
	// transaction ledger lock prevents two workers from managing the same scope.
	temp, err := os.MkdirTemp(socketDirectory, "w-")
	if err != nil {
		return nil, err
	}
	socket := filepath.Join(temp, "rpc")
	success := false
	defer func() {
		if !success {
			_ = os.Remove(socket)
			_ = os.Remove(temp)
		}
	}()
	ns, err := registry.Namespace(c.Reference)
	if err != nil {
		return nil, err
	}
	defer ns.Close()
	parent, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	defer listener.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		return nil, err
	}
	f, err := listener.File()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	// Bounding-set reduction alone does not drop an already permitted capability
	// when the broker inherited NoNewPrivileges. Disable root's implicit exec
	// capabilities and carry only the two explicit ambient capabilities instead.
	cmd := exec.CommandContext(ctx, "nsenter", "--net=/proc/self/fd/3", "--", setpriv,
		"--bounding-set=-all,+net_admin,+net_raw", "--inh-caps=-all,+net_admin,+net_raw",
		"--ambient-caps=-all,+net_admin,+net_raw", "--securebits=+noroot,+noroot_locked",
		"--no-new-privs", "--", exe, "-role", "network-domain-worker")
	cmd.ExtraFiles = []*os.File{ns, parent, f}
	cmd.Stdin = bytes.NewReader(data)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	var diagnostic boundedDiagnostic
	cmd.Stderr = &diagnostic
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	p := &Process{Client: Client{Socket: socket, Reference: c.Reference}, cmd: cmd, done: make(chan struct{}), socket: socket}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	ready, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		probe, stop := context.WithTimeout(ready, 300*time.Millisecond)
		err = p.Client.Call(probe, "status", nil, nil)
		stop()
		if err == nil {
			success = true
			return p, nil
		}
		select {
		case <-p.done:
			return nil, fmt.Errorf("namespace worker startup: %v: %s", p.err, diagnostic.String())
		case <-ready.Done():
			p.Close()
			return nil, fmt.Errorf("namespace worker readiness: %w", ready.Err())
		case <-time.After(30 * time.Millisecond):
		}
	}
}

type boundedDiagnostic struct {
	mu sync.Mutex
	b  []byte
}

func (d *boundedDiagnostic) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := len(p)
	left := 4096 - len(d.b)
	if len(p) > left {
		p = p[:left]
	}
	d.b = append(d.b, p...)
	return n, nil
}
func (d *boundedDiagnostic) String() string { d.mu.Lock(); defer d.mu.Unlock(); return string(d.b) }
