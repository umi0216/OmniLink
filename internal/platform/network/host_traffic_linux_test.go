//go:build linux

package network

import (
	"context"
	"encoding/json"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/transport/packet"
	"testing"
	"time"
)

func hostPrivateTest(t *testing.T) bool {
	t.Helper()
	if os.Getenv("OMNILINK_HOST_TRAFFIC") == "1" {
		self, _ := os.Readlink("/proc/self/ns/net")
		host, _ := os.Readlink("/proc/1/ns/net")
		if self == host {
			t.Fatal("private namespace required")
		}
		return true
	}
	if exec.Command("unshare", "-Urn", "true").Run() != nil {
		t.Skip("user namespaces unavailable")
	}
	exe, _ := os.Executable()
	cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "OMNILINK_HOST_TRAFFIC=1")
	b, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("%v\n%s", e, b)
	}
	t.Log(string(b))
	return false
}
func hostPacketReceived(fd int, source, destination, protocol string, port uint16, timeout time.Duration) bool {
	until := time.Now().Add(timeout)
	for time.Now().Before(until) {
		unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 30)
		b := make([]byte, 4096)
		n, _, e := unix.Recvfrom(fd, b, 0)
		if e != nil || n < 14 {
			continue
		}
		p, ok := packet.ParseNative(b[14:n])
		if ok && p.Source.String() == source && p.Destination.String() == destination && p.Network == protocol && (port == 0 || p.DestinationPort == port) {
			return true
		}
	}
	return false
}
func TestHostVLANFilterAndNATTraffic(t *testing.T) {
	if !hostPrivateTest(t) {
		return
	}
	ctx := context.Background()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 1000, ip: ip}
	if e := l.EnableKernelGuard(); e != nil {
		t.Fatal(e)
	}
	l.enableHostNetworks(t.TempDir())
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
	command("link", "add", "wan0", "type", "veth", "peer", "name", "outside0")
	command("link", "set", "wan0", "up")
	command("link", "set", "outside0", "up")
	command("address", "add", "198.51.100.1/24", "dev", "wan0")
	outside, _ := net.InterfaceByName("outside0")
	command("neigh", "add", "198.51.100.2", "lladdr", outside.HardwareAddr.String(), "dev", "wan0", "nud", "permanent")
	m, e := Open(filepath.Join(t.TempDir(), "ledger"), l, 30*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	clientFD, wanFD := siteRawSocket(t, "client42"), siteRawSocket(t, "outside0")
	for _, mode := range []string{"masquerade", "snat", "dnat"} {
		t.Run(mode, func(t *testing.T) {
			s := testHost()
			s.Addresses = []string{"192.0.2.1/24"}
			s.Zone.Rules = []HostRule{{Direction: "input", Family: "ipv4", Protocol: "icmp", Source: "192.0.2.20/32", Action: "accept"}, {Direction: "forward", Family: "ipv4", Protocol: "any", Action: "accept"}}
			n := HostNAT{Kind: mode, Source: "192.0.2.0/24", Egress: "wan0"}
			if mode == "snat" {
				n.ToAddress = "198.51.100.1"
			}
			if mode == "dnat" {
				n = HostNAT{Kind: mode, Destination: "192.0.2.1", Protocol: "udp", Port: 5300, ToAddress: "198.51.100.2", ToPort: 5400}
			}
			s.NAT = []HostNAT{n}
			b, _ := json.Marshal(s)
			r := Request{Owner: Owner{Network: "local-system", Node: "local", Binding: "lan"}, Revision: mode, Resources: []Resource{{Kind: HostNetwork, ID: "lan", Spec: b}}}
			p, e := m.Plan(ctx, r)
			if e != nil {
				t.Fatal(e)
			}
			state, e := m.Apply(ctx, p)
			if e != nil {
				actual, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", hostTable(s))
				expected, _ := json.Marshal(hostNFT(s, state.Transaction))
				t.Logf("ACTUAL %s\nEXPECTED %s", actual, expected)
				t.Fatal(e)
			}
			if _, e = m.Confirm(ctx, r.Owner, state.Transaction); e != nil {
				t.Fatal(e)
			}
			client, _ := net.InterfaceByName("client42")
			for _, addr := range []string{"192.0.2.20", "192.0.2.21"} {
				command("neigh", "replace", addr, "lladdr", client.HardwareAddr.String(), "dev", s.Name, "nud", "permanent")
			}
			siteInject(t, clientFD, "client42", s.Name, nativeEcho("192.0.2.20", "192.0.2.1"))
			if !siteReceived(clientFD, "192.0.2.1", "192.0.2.20", time.Second) {
				t.Fatal("allowed zone input lost")
			}
			siteInject(t, clientFD, "client42", s.Name, nativeEcho("192.0.2.21", "192.0.2.1"))
			if siteReceived(clientFD, "192.0.2.1", "192.0.2.21", 150*time.Millisecond) {
				t.Fatal("denied zone input admitted")
			}
			if mode == "dnat" {
				siteInject(t, clientFD, "client42", s.Name, providerUDP("192.0.2.20", "192.0.2.1", 41000, 5300))
				if !hostPacketReceived(wanFD, "192.0.2.20", "198.51.100.2", "udp", 5400, time.Second) {
					t.Fatal("DNAT did not rewrite target")
				}
			} else {
				siteInject(t, clientFD, "client42", s.Name, nativeEcho("192.0.2.20", "198.51.100.2"))
				if !siteReceived(wanFD, "198.51.100.1", "198.51.100.2", time.Second) {
					t.Fatal("source NAT did not rewrite source")
				}
			}
			flows, e := dumpOwnedConntrack(ctx, hostNATLabel(s, state.Transaction))
			if e != nil || len(flows) != 1 {
				t.Fatalf("NAT ownership label: %d %v", len(flows), e)
			}
			for _, flow := range flows {
				if !hostNATFlow(s, flow.flow) {
					t.Fatal("NAT tuple differs from policy")
				}
			}
			if _, e = m.Recover(ctx, r.Owner, state.Transaction); e != nil {
				t.Fatal(e)
			}
			flows, e = dumpOwnedConntrack(ctx, hostNATLabel(s, state.Transaction))
			if e != nil || len(flows) != 0 {
				t.Fatalf("NAT conntrack leaked: %d %v", len(flows), e)
			}
		})
	}
}
