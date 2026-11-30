//go:build linux

package ipsec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/authorization"
)

// Session owns one namespace worker and its private datagram channels. It is
// ephemeral: a broker restart cannot resurrect an old key or authorization.
type Session struct {
	run     context.Context
	Wire    net.Conn
	Packets net.Conn
	ready   chan error
	done    chan struct{}
	stop    context.CancelFunc
	once    sync.Once
	lease   authorization.Lease
	cmd     *exec.Cmd
}

func (s *Session) Ready() <-chan error   { return s.ready }
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) Renew(until time.Time) error {
	if s.run != nil && s.run.Err() != nil {
		return errors.New("IPsec session closed")
	}
	if until.IsZero() {
		s.lease.Revoke()
		s.stop()
		return nil
	}
	now := time.Now()
	return s.lease.Confirm(0, now, until, now, MaxLease)
}
func (s *Session) Close() error {
	s.once.Do(func() { s.stop(); s.Wire.Close(); s.Packets.Close() })
	<-s.done
	return nil
}
func socketPair() (net.Conn, *os.File, error) {
	fds, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return nil, nil, e
	}
	a, b := os.NewFile(uintptr(fds[0]), "ipsec-parent"), os.NewFile(uintptr(fds[1]), "ipsec-worker")
	c, e := net.FileConn(a)
	a.Close()
	if e != nil {
		b.Close()
		return nil, nil, e
	}
	return c, b, nil
}

// boundedLog drains a child without exposing configuration or allowing an
// unbounded stderr allocation. The public error reports only its lifecycle.
type boundedLog struct {
	mu    sync.Mutex
	bytes []byte
}

func (l *boundedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(p)
	if len(p) > 4096 {
		p = p[len(p)-4096:]
	}
	l.bytes = append(l.bytes, p...)
	if len(l.bytes) > 4096 {
		l.bytes = l.bytes[len(l.bytes)-4096:]
	}
	return n, nil
}

func startSession(parent context.Context, spec Spec, until time.Time) (*Session, error) {
	if e := spec.Validate(); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(parent)
	s := &Session{run: ctx, ready: make(chan error, 1), done: make(chan struct{}), stop: cancel}
	if e := s.Renew(until); e != nil {
		cancel()
		return nil, e
	}
	wire, wchild, e := socketPair()
	if e != nil {
		cancel()
		return nil, e
	}
	defer wchild.Close()
	packets, pchild, e := socketPair()
	if e != nil {
		cancel()
		wire.Close()
		return nil, e
	}
	defer pchild.Close()
	s.Wire, s.Packets = wire, packets
	fail := func() { cancel(); wire.Close(); packets.Close() }
	executable, e := os.Executable()
	if e != nil {
		fail()
		return nil, e
	}
	body, e := json.Marshal(spec)
	if e != nil {
		fail()
		return nil, e
	}
	cmd := exec.CommandContext(ctx, executable, "-role", "ipsec-worker")
	cmd.Stdin = bytes.NewReader(body)
	netns, e := os.Open("/proc/self/ns/net")
	if e != nil {
		fail()
		return nil, e
	}
	defer netns.Close()
	mntns, e := os.Open("/proc/self/ns/mnt")
	if e != nil {
		fail()
		return nil, e
	}
	defer mntns.Close()
	cmd.ExtraFiles = []*os.File{wchild, pchild, netns, mntns}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWNS, Pdeathsig: syscall.SIGKILL, Setpgid: true}
	cmd.WaitDelay = time.Second
	cmd.Stderr = &boundedLog{}
	output, e := cmd.StdoutPipe()
	if e != nil {
		fail()
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		output.Close()
		fail()
		return nil, e
	}
	s.cmd = cmd
	// Cancel the complete owned group, including a daemon still starting. The
	// worker and daemon each also set a parent-death signal for broker crashes.
	kill := context.AfterFunc(ctx, func() { _ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL); wire.Close(); packets.Close() })
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		scan := bufio.NewScanner(io.LimitReader(output, 1025))
		scan.Buffer(make([]byte, 256), 1024)
		if !scan.Scan() {
			s.ready <- errors.New("IPsec worker exited before readiness")
			cancel()
			return
		}
		var status struct {
			Ready bool `json:"ready"`
		}
		if json.Unmarshal(scan.Bytes(), &status) != nil || !status.Ready {
			s.ready <- errors.New("invalid IPsec worker readiness")
			cancel()
			return
		}
		s.ready <- nil
	}()
	leaseDone := make(chan struct{})
	go func() {
		defer close(s.done)
		defer kill()
		_ = cmd.Wait()
		cancel()
		wire.Close()
		packets.Close()
		output.Close()
		<-readDone
		<-leaseDone
	}()
	go func() {
		defer close(leaseDone)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !s.lease.Valid(time.Now()) {
					cancel()
					return
				}
			}
		}
	}()
	return s, nil
}
