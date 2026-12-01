//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"stunturn/internal/httpx"
)

type HelperConfig struct {
	AllowHostNetworks   bool   `json:"allow_host_networks,omitempty"`
	IPsecSocket         string `json:"ipsec_socket,omitempty"`
	AllowDNSCapture     bool   `json:"allow_dns_capture,omitempty"`
	AllowDefaultCapture bool   `json:"allow_default_capture,omitempty"`
	AllowSiteNAT        bool   `json:"allow_site_nat,omitempty"`
	AllowSiteRouting    bool   `json:"allow_site_routing,omitempty"`
	AllowKernelGuard    bool   `json:"allow_kernel_guard,omitempty"`
	ServiceUID          int    `json:"service_uid"`
	ServiceGID          int    `json:"service_gid"`
	Socket              string `json:"socket"`
	StateDirectory      string `json:"state_directory"`
	ConfirmSeconds      int    `json:"confirm_seconds"`
}
type credentialListener struct {
	*net.UnixListener
	uid uint32
}

func (l credentialListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := conn.SyscallConn()
		var cred *unix.Ucred
		if err == nil {
			err = raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		}
		if err == nil && cred != nil && (cred.Uid == 0 || cred.Uid == l.uid) {
			return conn, nil
		}
		conn.Close()
	}
}
func RunHelper(ctx context.Context, c HelperConfig) error {
	if os.Geteuid() != 0 {
		return errors.New("network helper requires root; the node must remain unprivileged")
	}
	if c.ServiceUID <= 0 || c.ServiceGID <= 0 || !filepath.IsAbs(c.Socket) || !filepath.IsAbs(c.StateDirectory) || c.ConfirmSeconds < 10 || c.ConfirmSeconds > 600 {
		return errors.New("invalid network helper configuration")
	}
	if c.IPsecSocket != "" && !filepath.IsAbs(c.IPsecSocket) {
		return errors.New("IPsec socket must be absolute")
	}
	driver, err := NewLinux(c.ServiceUID)
	if err != nil {
		return err
	}
	if c.AllowKernelGuard {
		if err = driver.EnableKernelGuard(); err != nil {
			return err
		}
	}
	if c.AllowDefaultCapture {
		if !c.AllowKernelGuard {
			return errors.New("default capture requires kernel guard")
		}
		driver.capture = true
	}
	if c.AllowDNSCapture {
		if !c.AllowKernelGuard {
			return errors.New("DNS capture requires kernel guard")
		}
		driver.dnsCapture = true
	}
	if c.AllowSiteRouting {
		if err = driver.EnableSiteRouting(); err != nil {
			return err
		}
	}
	if c.AllowSiteNAT {
		if !c.AllowSiteRouting {
			return errors.New("site NAT requires site routing")
		}
		driver.siteNAT = true
	}
	if c.AllowHostNetworks {
		if err = driver.enableHostNetworks(filepath.Join(c.StateDirectory, "host")); err != nil {
			return err
		}
	}
	manager, err := Open(c.StateDirectory, driver, time.Duration(c.ConfirmSeconds)*time.Second)
	if err != nil {
		return err
	}
	defer manager.Close()
	if err = manager.RestoreSafety(ctx); err != nil {
		return fmt.Errorf("restore network safety: %w", err)
	}
	dir := filepath.Dir(c.Socket)
	if err = os.Mkdir(dir, 0750); err == nil {
		if err = os.Chown(dir, 0, c.ServiceGID); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	// Verify the directory with lstat below; never change permissions on an
	// existing directory supplied by an operator.
	var st unix.Stat_t
	if err = unix.Lstat(dir, &st); err != nil {
		return err
	}
	if !info.IsDir() || st.Uid != 0 || st.Gid != uint32(c.ServiceGID) || info.Mode().Perm() != 0750 {
		return errors.New("socket directory must be root-owned, service-group 0750")
	}
	if info, err = os.Lstat(c.Socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("refusing to replace a non-socket path")
		}
		// Exclusive ledger lock already excludes another instance of this helper.
		probe, e := net.DialTimeout("unix", c.Socket, time.Second)
		if e == nil {
			probe.Close()
			return errors.New("network helper socket is in use")
		}
		if err = os.Remove(c.Socket); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chown(c.Socket, 0, c.ServiceGID); err != nil {
		return err
	}
	if err = os.Chmod(c.Socket, 0660); err != nil {
		return err
	}
	reconcile := func(startup bool) {
		cctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if e := manager.Reconcile(cctx, startup); e != nil {
			slog.Warn("network recovery needs attention", "error", e)
		}
	}
	reconcile(true)
	if err = notifyNetworkReady(); err != nil {
		return err
	}
	handler, closeProxy := ipsecProxy(ctx, c.IPsecSocket, Handler(manager))
	defer closeProxy()
	server := httpx.Server("", handler)
	server.ReadTimeout = 30 * time.Second
	server.WriteTimeout = 40 * time.Second
	result := make(chan error, 1)
	go func() { result <- server.Serve(credentialListener{listener, uint32(c.ServiceUID)}) }()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			reconcile(false)
		case err = <-result:
			if !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("network helper: %w", err)
			}
			return nil
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			err = server.Shutdown(shutdown)
			reconcile(true)
			return err
		}
	}
}
