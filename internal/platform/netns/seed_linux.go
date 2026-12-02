//go:build linux

package netns

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func seed(parent context.Context) (*os.File, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	a, b := os.NewFile(uintptr(fds[0]), "namespace-parent"), os.NewFile(uintptr(fds[1]), "namespace-seed")
	defer b.Close()
	raw, err := net.FileConn(a)
	a.Close()
	if err != nil {
		return nil, err
	}
	c := raw.(*net.UnixConn)
	defer c.Close()
	current, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return nil, err
	}
	defer current.Close()
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, "-role", "network-domain-seed")
	cmd.ExtraFiles = []*os.File{b, current}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	b.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	data, oob := make([]byte, 16), make([]byte, unix.CmsgSpace(4))
	n, on, flags, _, readErr := c.ReadMsgUnix(data, oob)
	waitErr := cmd.Wait()
	var received []int
	messages, parseErr := unix.ParseSocketControlMessage(oob[:on])
	if parseErr == nil {
		for _, m := range messages {
			values, e := unix.ParseUnixRights(&m)
			if e != nil {
				parseErr = e
				break
			}
			received = append(received, values...)
		}
	}
	if readErr != nil || waitErr != nil || parseErr != nil || flags&unix.MSG_CTRUNC != 0 || string(data[:n]) != "netns-v1" || len(received) != 1 {
		for _, fd := range received {
			unix.Close(fd)
		}
		return nil, errors.New("isolated namespace creation failed")
	}
	unix.CloseOnExec(received[0])
	return os.NewFile(uintptr(received[0]), "managed-network-namespace"), nil
}

// RunSeed is an internal fixed child entry point, never a caller-supplied
// executable. The parent pins the received FD before the last reference closes.
func RunSeed() error {
	if os.Geteuid() != 0 {
		return errors.New("namespace seed requires root")
	}
	parent := os.NewFile(4, "parent-network-namespace")
	defer parent.Close()
	if _, _, err := namespaceStat(parent); err != nil {
		return errors.New("namespace seed parent descriptor invalid")
	}
	current, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return err
	}
	defer current.Close()
	before, err := parent.Stat()
	if err != nil {
		return err
	}
	after, err := current.Stat()
	if err != nil || os.SameFile(before, after) {
		return errors.New("namespace seed is not isolated")
	}
	fd := os.NewFile(3, "namespace-private-channel")
	c, err := net.FileConn(fd)
	fd.Close()
	if err != nil {
		return err
	}
	defer c.Close()
	u, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("namespace seed requires private Unix channel")
	}
	_, _, err = u.WriteMsgUnix([]byte("netns-v1"), unix.UnixRights(int(current.Fd())), nil)
	return err
}
