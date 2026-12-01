//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func hostUnit(token string) string { return "omnilink-dhcp-" + token + ".service" }
func (l *Linux) hostDHCPPaths(token string) (string, string) {
	base := filepath.Join(l.hostDirectory, token)
	return base + ".conf", base + ".leases"
}
func hostDHCPConfig(s HostSpec, leaseFile string) string {
	d := s.DHCP
	var mask string
	start, _ := netip.ParseAddr(d.Start)
	for _, text := range s.Addresses {
		p, _ := netip.ParsePrefix(text)
		if p.Contains(start) {
			bits := p.Bits()
			b := uint32(0xffffffff) << uint(32-bits)
			mask = fmt.Sprintf("%d.%d.%d.%d", b>>24, (b>>16)&255, (b>>8)&255, b&255)
			break
		}
	}
	lines := []string{"port=0", "pid-file=", "log-facility=-", "no-hosts", "no-resolv", "bind-interfaces", "except-interface=lo", "interface=" + s.Name, "user=root", "group=root", "dhcp-leasefile=" + leaseFile, "dhcp-lease-max=4096", "dhcp-range=" + d.Start + "," + d.End + "," + mask + "," + strconv.Itoa(d.LeaseSeconds) + "s", "dhcp-option=option:router"}
	if d.Router != "" {
		lines[len(lines)-1] += "," + d.Router
	}
	// Empty means advertise no DNS server, rather than claiming this node serves DNS.
	lines = append(lines, "dhcp-option=option:dns-server")
	if len(d.DNS) > 0 {
		lines[len(lines)-1] += "," + strings.Join(d.DNS, ",")
	}
	for _, r := range d.Reservations {
		lines = append(lines, "dhcp-host="+r.MAC+","+r.Address)
	}
	return strings.Join(lines, "\n") + "\n"
}
func hostCommand(ctx context.Context, name string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, name, args...)
	cmd.WaitDelay = time.Second
	var out, stderr limitedOutput
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	e := cmd.Run()
	if e != nil {
		return "", fmt.Errorf("%s: %w (%s)", name, e, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(out.String()), nil
}
func (l *Linux) hostDHCPPresent(ctx context.Context, token string) (bool, error) {
	out, e := hostCommand(ctx, "systemctl", "show", hostUnit(token), "--property=LoadState", "--value")
	if e != nil {
		return false, e
	}
	return out != "not-found", nil
}
func (l *Linux) startHostDHCP(ctx context.Context, s HostSpec, token string) error {
	if !validToken(token) {
		return errors.New("invalid DHCP ownership")
	}
	present, e := l.hostDHCPPresent(ctx, token)
	if e != nil {
		return e
	}
	if present {
		return errors.New("DHCP unit already exists")
	}
	if e = os.MkdirAll(l.hostDirectory, 0700); e != nil {
		return e
	}
	info, e := os.Lstat(l.hostDirectory)
	if e != nil {
		return e
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("DHCP state directory must be private")
	}
	config, lease := l.hostDHCPPaths(token)
	file, e := os.OpenFile(config, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = file.WriteString(hostDHCPConfig(s, lease))
	if e == nil {
		e = file.Sync()
	}
	closeErr := file.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	namespace, e := l.hostDHCPNamespace(ctx)
	if e != nil {
		return e
	}
	if _, e = hostCommand(ctx, l.dnsmasq, "--test", "--conf-file="+config); e != nil {
		return e
	}
	_, e = hostCommand(ctx, "systemd-run", "--quiet", "--collect", "--unit="+hostUnit(token), "--description=OmniLink DHCP "+token,
		"--property=Type=exec", "--property=Restart=on-failure", "--property=RestartSec=2", "--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=ReadWritePaths="+l.hostDirectory, "--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SETGID", "--property=NetworkNamespacePath="+namespace, "--", l.dnsmasq, "--keep-in-foreground", "--conf-file="+config)
	if e != nil {
		return e
	}
	// Type=exec confirms execve, not successful daemon initialization. Require
	// running state after its initial config/socket setup; later reconciles also
	// reject restart loops instead of presenting them as healthy DHCP.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(300 * time.Millisecond):
	}
	return l.inspectHostDHCP(ctx, s, token, true)
}

// The hardened helper cannot read PID 1's namespace symlink. Ask a fixed,
// unprivileged systemd probe to identify the manager's default network namespace
// and compare it to our own. No CAP_SYS_PTRACE or CAP_SYS_ADMIN is added. Only
// the stable host namespace is supported for production DHCP; never silently
// start it in a different namespace. The internal override is for isolated QA.
func (l *Linux) hostDHCPNamespace(ctx context.Context) (string, error) {
	if l.hostNamespacePath != "" {
		return l.hostNamespacePath, nil
	}
	own, e := os.Readlink("/proc/self/ns/net")
	if e != nil {
		return "", e
	}
	readlink, e := exec.LookPath("readlink")
	if e != nil {
		return "", e
	}
	host, e := hostCommand(ctx, "systemd-run", "--quiet", "--collect", "--wait", "--pipe", "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=", "--", readlink, "/proc/self/ns/net")
	if e != nil {
		return "", e
	}
	if host != own {
		return "", errors.New("DHCP requires the helper to run in the host network namespace")
	}
	return "/proc/1/ns/net", nil
}
func (l *Linux) inspectHostDHCP(ctx context.Context, s HostSpec, token string, complete bool) error {
	present, e := l.hostDHCPPresent(ctx, token)
	if e != nil {
		return e
	}
	if !present {
		if complete {
			return errors.New("DHCP service missing")
		}
		return nil
	}
	description, e := hostCommand(ctx, "systemctl", "show", hostUnit(token), "--property=Description", "--value")
	if e != nil {
		return e
	}
	if description != "OmniLink DHCP "+token {
		return errors.New("DHCP unit ownership changed")
	}
	config, lease := l.hostDHCPPaths(token)
	b, e := os.ReadFile(config)
	if e != nil {
		return e
	}
	if string(b) != hostDHCPConfig(s, lease) {
		return errors.New("DHCP configuration changed externally")
	}
	command, e := hostCommand(ctx, "systemctl", "show", hostUnit(token), "--property=ExecStart", "--value")
	if e != nil {
		return e
	}
	if !strings.Contains(command, "argv[]="+l.dnsmasq+" --keep-in-foreground --conf-file="+config+" ;") {
		return errors.New("DHCP command changed externally")
	}
	if complete {
		state, e := hostCommand(ctx, "systemctl", "show", hostUnit(token), "--property=ActiveState", "--value")
		if e != nil {
			return e
		}
		if state != "active" {
			return errors.New("DHCP service is not active")
		}
	}
	return nil
}
func (l *Linux) stopHostDHCP(ctx context.Context, s HostSpec, token string) error {
	if e := l.inspectHostDHCP(ctx, s, token, false); e != nil {
		return e
	}
	present, e := l.hostDHCPPresent(ctx, token)
	if e != nil {
		return e
	}
	if present {
		if _, e = hostCommand(ctx, "systemctl", "stop", hostUnit(token)); e != nil {
			return e
		}
	}
	config, lease := l.hostDHCPPaths(token)
	for _, p := range []string{config, lease} {
		if e = os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	return nil
}
