//go:build linux

package network

import (
	"os"
	"os/exec"
	"stunturn/internal/platform/netns"
)

// NewNamespaceLinux keeps TUN ownership inside a verified isolated worker.
// Unlike the host helper, no unprivileged process opens these devices directly;
// the worker exports a bounded packet channel through authenticated local IPC.
func NewNamespaceLinux(expected, parent *os.File) (*Linux, error) {
	if err := netns.VerifyCurrent(expected, parent); err != nil {
		return nil, err
	}
	path, err := exec.LookPath("ip")
	if err != nil {
		return nil, err
	}
	return &Linux{uid: 0, ip: path}, nil
}
