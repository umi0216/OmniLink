//go:build linux

package network

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDNSCaptureValidation(t *testing.T) {
	l := &Linux{uid: 165535, nft: "nft", dnsCapture: true}
	r := Request{Owner: Owner{"n", "node", "binding"}, Revision: "1", KernelGuard: true, Resources: []Resource{resourceSpec(t, DNS, "dns", DNSSpec{Port: 1053})}}
	if err := l.Validate(r); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"unguarded": func(r *Request) { r.KernelGuard = false },
		"mesh":      func(r *Request) { r.Mesh = true },
		"capture":   func(r *Request) { r.Capture = &CaptureSpec{} },
		"mixed":     func(r *Request) { r.Resources = append(r.Resources, resourceSpec(t, TUN, "tun", InterfaceSpec{})) },
		"port":      func(r *Request) { r.Resources[0] = resourceSpec(t, DNS, "dns", DNSSpec{Port: 53}) },
		"service uid": func(r *Request) {
			u := uint32(165535)
			r.Resources[0] = resourceSpec(t, DNS, "dns", DNSSpec{Port: 1053, UID: &u})
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := r
			v.Resources = append([]Resource(nil), r.Resources...)
			change(&v)
			if l.Validate(v) == nil {
				t.Fatal("unsafe DNS capture")
			}
		})
	}
	l.dnsCapture = false
	if l.Validate(r) == nil {
		t.Fatal("missing opt-in")
	}
}

func dnsEchoListener(t *testing.T, address, answer string) {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 64)
				if _, err := c.Read(b); err == nil {
					c.Write([]byte(answer))
				}
			}()
		}
	}()
	u, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 64)
		for {
			_, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			u.WriteTo([]byte(answer), a)
		}
	}()
}

func TestDNSCaptureNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_DNS_TEST_CHILD") == "1" {
		for _, a := range []string{"127.0.0.1:11053", "[::1]:11053"} {
			dnsEchoListener(t, a, "managed")
		}
		fmt.Println("READY")
		io.Copy(io.Discard, os.Stdin)
		return
	}
	if os.Getenv("OMNILINK_TEST_DNS_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-n", "true").Run(); err != nil {
			t.Skip("requires isolated root namespace with distinct listener UID")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-n", exe, "-test.run=^TestDNSCaptureNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_DNS_NAMESPACE=1")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 165535, ip: ip, dnsCapture: true}
	if err := l.EnableKernelGuard(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"link", "set", "lo", "up"}, {"-6", "address", "add", "::2/128", "dev", "lo", "nodad"}} {
		if _, err := l.run(ctx, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []string{"127.0.0.2:53", "[::2]:53"} {
		dnsEchoListener(t, a, "physical")
	}
	exe, _ := os.Executable()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestDNSCaptureNamespace$")
	cmd.Env = append(os.Environ(), "OMNILINK_DNS_TEST_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 165535, Gid: 165535}}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { input.Close(); cmd.Process.Kill(); cmd.Wait() }()
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "READY\n" {
		t.Fatal(line, err)
	}
	m, err := Open(filepath.Join(t.TempDir(), "ledger"), l, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	u := uint32(0)
	r := Request{Owner: Owner{"n", "node", "binding"}, Revision: "1", KernelGuard: true, Resources: []Resource{resourceSpec(t, DNS, "dns", DNSSpec{Port: 11053, UID: &u})}}
	s, err := m.Apply(ctx, txnPlan(t, m, r))
	if err != nil {
		entry := m.state.Entries[ownerKey(r.Owner)]
		if entry != nil {
			data, _ := l.nftRun(ctx, nil, "-j", "list", "table", "inet", dnsTable)
			actual, _ := canonicalNFT(data, float64(53))
			dns, _ := DecodeDNS(r.Resources[0])
			expectedJSON, _ := json.Marshal(nftObject{"nftables": dnsObjects(dns, entry.Token, l.uid)})
			expected, _ := canonicalNFT(expectedJSON, float64(53))
			for k, a := range actual {
				b, _ := json.Marshal(a)
				e, _ := json.Marshal(expected[k])
				if string(b) != string(e) {
					t.Logf("%s actual=%s expected=%s", k, b, e)
				}
			}
		}
		t.Fatal(err)
	}
	lease := func(until time.Time) {
		t.Helper()
		if err := m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{Owner: r.Owner, Transaction: s.Transaction}, Until: until}); err != nil {
			t.Fatal(err)
		}
	}
	lease(time.Now().Add(MaxGuardLease))
	if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	query := func(c net.Conn, want string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		_, err := c.Write([]byte("query"))
		if err != nil {
			if want == "" {
				return
			}
			t.Fatal(err)
		}
		b := make([]byte, 64)
		n, err := c.Read(b)
		if want == "" {
			if err == nil {
				t.Fatalf("leaked DNS response: %q", b[:n])
			}
			return
		}
		if err != nil || string(b[:n]) != want {
			t.Fatalf("want %s got %s: %v", want, b[:n], err)
		}
	}
	var retained []net.Conn
	for _, address := range []string{"127.0.0.2:53", "[::2]:53"} {
		for _, proto := range []string{"tcp", "udp"} {
			c, err := net.DialTimeout(proto, address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			query(c, "managed")
			if proto == "udp" {
				retained = append(retained, c)
				defer c.Close()
			} else {
				c.Close()
			}
		}
	}
	lease(time.Time{})
	for _, c := range retained {
		query(c, "")
	}
	lease(time.Now().Add(MaxGuardLease))
	for _, c := range retained {
		query(c, "managed")
	}
	// An unrelated modification must be retained for operator inspection.
	if _, err = l.nftRun(ctx, []byte("add chain inet "+dnsTable+" foreign\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if err = l.Verify(ctx, r.Owner, s.Transaction, r.Resources[0]); err == nil {
		t.Fatal("foreign DNS chain adopted")
	}
	if err = l.Remove(ctx, r.Owner, s.Transaction, r.Resources[0]); err == nil {
		t.Fatal("foreign DNS chain deleted")
	}
	if _, err = l.nftRun(ctx, []byte("delete chain inet "+dnsTable+" foreign\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	// Startup reconstructs an empty lease, never implicit authorization.
	if _, err = l.nftRun(ctx, []byte("delete table inet "+dnsTable+"\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if err = m.RestoreSafety(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range retained {
		query(c, "")
	}
	lease(time.Now().Add(MaxGuardLease))
	for _, c := range retained {
		query(c, "managed")
	}
	input.Close()
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if err = m.Renew(ctx, GuardLease{TransactionRef: TransactionRef{Owner: r.Owner, Transaction: s.Transaction}, Until: time.Now().Add(MaxGuardLease)}); err == nil {
		t.Fatal("renewed without DNS listeners")
	}
	lease(time.Time{})
	if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	for _, c := range retained {
		query(c, "physical")
	}
	flows, err := dumpOwnedConntrack(ctx, dnsLabel(s.Transaction))
	if err != nil || len(flows) != 0 {
		t.Fatal("owned mappings remain", len(flows), err)
	}
	t.Log("dual-stack TCP/UDP redirect, lease revocation, boot restoration and exact conntrack cleanup passed")
}
