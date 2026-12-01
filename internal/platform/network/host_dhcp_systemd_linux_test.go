//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Opt-in only: a root test runner starts a transient unit in its own network
// namespace. No DHCP or firewall changes are made in the server's real network.
func TestHostDHCPSystemdNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_DHCP_SYSTEMD_QA") != "1" {
		t.Skip("explicit isolated root/systemd acceptance")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if self == host {
		t.Fatal("run under unshare -n")
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 1000, ip: ip, hostNamespacePath: "/proc/" + strconv.Itoa(os.Getpid()) + "/ns/net"}
	if e := l.EnableKernelGuard(); e != nil {
		t.Fatal(e)
	}
	// /run survives systemd's PrivateTmp and is accessible from the transient unit.
	dir, e := os.MkdirTemp("/run", "omnilink-dhcp-qa-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	if e = l.enableHostNetworks(filepath.Join(dir, "dhcp")); e != nil {
		t.Fatal(e)
	}
	command := func(args ...string) {
		t.Helper()
		if _, e := l.run(ctx, args...); e != nil {
			t.Fatal(e)
		}
	}
	command("link", "add", "eth0", "type", "veth", "peer", "name", "client0")
	command("link", "set", "eth0", "up")
	command("link", "set", "client0", "up")
	command("link", "add", "link", "client0", "name", "client42", "type", "vlan", "id", "42")
	command("link", "set", "client42", "up")
	client, _ := net.InterfaceByName("client42")
	s := testHost()
	s.Addresses = []string{"192.0.2.1/24"}
	s.DHCP = &HostDHCP{Start: "192.0.2.100", End: "192.0.2.120", LeaseSeconds: 3600, Router: "192.0.2.1", DNS: []string{"192.0.2.53"}, Reservations: []HostReservation{{MAC: client.HardwareAddr.String(), Address: "192.0.2.10"}}}
	m, e := Open(filepath.Join(dir, "ledger"), l, 30*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { m.Close() }()
	data, _ := json.Marshal(s)
	r := Request{Owner: Owner{Network: "local-system", Node: "local", Binding: "lan"}, Revision: "qa", Resources: []Resource{{Kind: HostNetwork, ID: "lan", Spec: data}}}
	p, e := m.Plan(ctx, r)
	if e != nil {
		t.Fatal(e)
	}
	state, e := m.Apply(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	recovered := false
	defer func() {
		if recovered {
			return
		}
		if t.Failed() {
			out, _ := hostCommand(ctx, "journalctl", "--no-pager", "-n", "30", "-u", hostUnit(state.Transaction))
			t.Log(out)
		}
		if _, e := m.Recover(ctx, r.Owner, state.Transaction); e != nil {
			t.Error(e)
		}
	}()
	if _, e = m.Confirm(ctx, r.Owner, state.Transaction); e != nil {
		t.Fatal(e)
	}
	fd := siteRawSocket(t, "client42")
	offer := hostDHCPExchange(t, fd, "client42", s.Name, client.HardwareAddr, 1, nil, nil, 2)
	offered := netip.AddrFrom4([4]byte(offer[16:20]))
	options := hostDHCPOptions(offer)
	if offered.String() != "192.0.2.10" || len(options[54]) != 4 {
		t.Fatalf("reservation or server identifier: %s %v", offered, options)
	}
	ack := hostDHCPExchange(t, fd, "client42", s.Name, client.HardwareAddr, 3, offer[16:20], options[54], 5)
	opts := hostDHCPOptions(ack)
	if net.IP(opts[3]).String() != "192.0.2.1" || net.IP(opts[6]).String() != "192.0.2.53" {
		t.Fatal("DHCP router/DNS options incorrect", opts)
	}
	_, lease := l.hostDHCPPaths(state.Transaction)
	b, e := os.ReadFile(lease)
	if e != nil || !strings.Contains(string(b), "192.0.2.10") {
		t.Fatalf("lease missing: %v %s", e, b)
	}
	// Helper restart retains the confirmed DHCP process and validates its owner.
	m.Close()
	m, e = Open(filepath.Join(dir, "ledger"), l, 30*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Reconcile(ctx, true); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Recover(ctx, r.Owner, state.Transaction); e != nil {
		t.Fatal(e)
	}
	recovered = true
	present, e := l.hostDHCPPresent(ctx, state.Transaction)
	if e != nil || present {
		t.Fatalf("DHCP unit leaked: %v %v", present, e)
	}
	t.Log("isolated systemd DHCP DORA, reservation, options, lease persistence, helper restart and cleanup passed")
}
func hostDHCPOptions(b []byte) map[byte][]byte {
	out := map[byte][]byte{}
	for i := 240; i < len(b); {
		code := b[i]
		i++
		if code == 255 {
			break
		}
		if code == 0 {
			continue
		}
		if i >= len(b) {
			break
		}
		n := int(b[i])
		i++
		if i+n > len(b) {
			break
		}
		out[code] = b[i : i+n]
		i += n
	}
	return out
}
func hostDHCPExchange(t *testing.T, fd int, source, destination string, mac net.HardwareAddr, kind byte, address, server []byte, want byte) []byte {
	t.Helper()
	boot := make([]byte, 240)
	boot[0] = 1
	boot[1] = 1
	boot[2] = 6
	binary.BigEndian.PutUint32(boot[4:8], 0x6f6d6e69)
	binary.BigEndian.PutUint16(boot[10:12], 0x8000)
	copy(boot[28:34], mac)
	copy(boot[236:], []byte{99, 130, 83, 99})
	boot = append(boot, 53, 1, kind)
	if address != nil {
		boot = append(boot, 50, 4)
		boot = append(boot, address...)
	}
	if server != nil {
		boot = append(boot, 54, 4)
		boot = append(boot, server...)
	}
	boot = append(boot, 55, 3, 1, 3, 6, 255)
	ip := make([]byte, 28+len(boot))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64
	ip[9] = 17
	copy(ip[16:20], []byte{255, 255, 255, 255})
	binary.BigEndian.PutUint16(ip[10:12], nativeChecksum(ip[:20]))
	binary.BigEndian.PutUint16(ip[20:22], 68)
	binary.BigEndian.PutUint16(ip[22:24], 67)
	binary.BigEndian.PutUint16(ip[24:26], uint16(len(ip)-20))
	copy(ip[28:], boot)
	for attempt := 0; attempt < 6; attempt++ {
		siteInject(t, fd, source, destination, ip)
		until := time.Now().Add(time.Second)
		for time.Now().Before(until) {
			unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 50)
			b := make([]byte, 2048)
			n, _, e := unix.Recvfrom(fd, b, 0)
			if e != nil || n < 14+20+8+240 || b[14]>>4 != 4 {
				continue
			}
			h := 14 + int(b[14]&15)*4
			if b[23] != 17 || binary.BigEndian.Uint16(b[h:h+2]) != 67 {
				continue
			}
			body := b[h+8 : n]
			if binary.BigEndian.Uint32(body[4:8]) != 0x6f6d6e69 {
				continue
			}
			opts := hostDHCPOptions(body)
			if len(opts[53]) == 1 && opts[53][0] == want {
				return body
			}
		}
	}
	t.Fatalf("DHCP response %d not received", want)
	return nil
}

// Read-only acceptance under the production helper capability bounding set.
func TestHostDHCPNamespaceDiscovery(t *testing.T) {
	if os.Getenv("OMNILINK_DHCP_NAMESPACE_QA") != "1" {
		t.Skip("explicit host-namespace discovery acceptance")
	}
	l := &Linux{}
	path, e := l.hostDHCPNamespace(context.Background())
	if e != nil || path != "/proc/1/ns/net" {
		t.Fatalf("namespace discovery: %s %v", path, e)
	}
}
