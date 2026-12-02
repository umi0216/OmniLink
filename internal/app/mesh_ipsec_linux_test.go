//go:build linux

package app

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/authorization"
	"stunturn/internal/connectivity"
	"stunturn/internal/platform/ipsec"
	"stunturn/internal/platform/netdomain"
	"stunturn/internal/platform/netns"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "-role" && (os.Args[2] == "network-domain-seed" || os.Args[2] == "network-domain-worker") {
		var err error
		switch os.Args[2] {
		case "network-domain-seed":
			err = netns.RunSeed()
		case "network-domain-worker":
			err = netdomain.RunWorker(context.Background())
		}
		if err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}
	if runDomainBusinessChild() {
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "-role" && os.Args[2] == "ipsec-worker" {
		if e := ipsec.RunWorker(context.Background()); e != nil {
			os.Stderr.WriteString(e.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func setupNativeIPsecTest(t *testing.T, parent context.Context, m *ClientManager, p PeerRule) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getenv("OMNILINK_IPSEC_KERNEL_TEST") != "1" {
		t.Skip("isolated root IPsec business acceptance")
	}
	for _, kind := range []string{"net", "mnt"} {
		a, e := os.Readlink("/proc/self/ns/" + kind)
		b, f := os.Readlink("/proc/1/ns/" + kind)
		if f != nil {
			b = os.Getenv("OMNILINK_IPSEC_TEST_PARENT_" + kind)
		}
		if e != nil || b == "" || a == b {
			t.Fatal("IPsec acceptance requires unshare -nm")
		}
	}
	if e := exec.Command("ip", "link", "set", "lo", "up").Run(); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(parent)
	manager := ipsec.NewManager(ctx)
	socket := filepath.Join(t.TempDir(), "ipsec.sock")
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	var handlers sync.WaitGroup
	s := &http.Server{Handler: http.StripPrefix("/ipsec", ipsec.Handler(ctx, manager, &handlers))}
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(l) }()
	t.Cleanup(func() { cancel(); s.Close(); manager.Close(); handlers.Wait(); <-done })
	m.config.NetworkSocket = socket
	m.ipsecAvailable.Store(true)
	lease := &authorization.Lease{}
	now := time.Now()
	if e := lease.Confirm(1, now, now.Add(time.Minute), now, time.Minute); e != nil {
		t.Fatal(e)
	}
	m.peering.leases[p.ID] = lease
}
func TestKernelIPsecBusinessPacketsRevocation(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeIPsecProfile, false)
}
func TestKernelIPsecSignalingBusinessRevocation(t *testing.T) {
	testNativePacketBusinessPacketsRevocationAndSharedRouter(t, connectivity.NativeIPsecProfile, true)
}
