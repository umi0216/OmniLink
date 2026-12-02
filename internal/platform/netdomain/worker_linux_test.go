//go:build linux

package netdomain

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"stunturn/internal/transport/packet"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "-role" {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		var err error
		switch os.Args[2] {
		case "network-domain-seed":
			err = netns.RunSeed()
		case "network-domain-worker":
			err = RunWorker(ctx)
		default:
			panic("unknown test child")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) > 2 && os.Args[1] == "-domain-udp" {
		label := os.Args[2]
		for _, address := range []string{"10.42.0.1:18080", "[fd42::1]:18080"} {
			c, err := net.ListenPacket("udp", address)
			if err != nil {
				panic(err)
			}
			go func() {
				b := make([]byte, 256)
				for {
					_, peer, err := c.ReadFrom(b)
					if err != nil {
						return
					}
					c.WriteTo([]byte(label), peer)
				}
			}()
		}
		fmt.Println("ready")
		select {}
	}
	if len(os.Args) > 3 && os.Args[1] == "-domain-dns" {
		c, err := net.DialTimeout("udp", "127.0.0.1:19053", time.Second)
		if err != nil {
			panic(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("same.mesh."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		b, _ := q.Pack()
		if _, err = c.Write(b); err != nil {
			panic(err)
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			panic(err)
		}
		if q.Unpack(buf[:n]) != nil {
			panic("invalid answer")
		}
		if os.Args[2] == "absent" {
			if len(q.Answers) != 0 {
				panic("expired DNS visible")
			}
			return
		}
		if len(q.Answers) != 1 || netip.AddrFrom4(q.Answers[0].Body.(*dnsmessage.AResource).A).String() != os.Args[3] {
			panic("wrong DNS domain")
		}
		return
	}
	os.Exit(m.Run())
}

func domainRequest(t *testing.T, ref netns.Ref) network.Request {
	t.Helper()
	owner, err := Owner(ref)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(kind network.Kind, id string, v any) network.Resource {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return network.Resource{Kind: kind, ID: id, Spec: b}
	}
	local := []string{"10.42.0.1/32", "fd42::1/128"}
	remote := []string{"10.42.0.2/31", "fd42::2/128"}
	out := network.GuardSpec{Direction: "consumer", Sources: local, Destinations: remote, Networks: []string{"tcp", "udp", "icmp"}}
	in := network.GuardSpec{Direction: "provider", Sources: remote, Destinations: local, Networks: []string{"tcp", "udp", "icmp"}}
	r := network.Request{Owner: owner, Revision: "test-1", Mesh: true, KernelGuard: true}
	r.Resources = append(r.Resources, encode(network.TUN, "tun", network.InterfaceSpec{Name: "ol-domain", MTU: 1280, Addresses: local}))
	r.Resources = append(r.Resources, encode(network.Firewall, "guard", network.GuardSpec{Interface: "ol-domain", Policies: []network.GuardSpec{out, in}}))
	routes := network.RouteSpec{Table: 22000}
	for i, dst := range remote {
		p := netip.MustParsePrefix(local[i])
		routes.Routes = append(routes.Routes, network.RouteEntry{Destination: dst, Interface: "ol-domain", Source: p.Addr().String(), Metric: 10}, network.RouteEntry{Destination: dst, Blackhole: true, Metric: 32000})
	}
	r.Resources = append(r.Resources, encode(network.Route, "routes", routes))
	for i, dst := range remote {
		r.Resources = append(r.Resources, encode(network.Rule, fmt.Sprint("rule-", i), network.RuleSpec{Mesh: true, Destination: dst, Table: 22000, Priority: 22000 + i}))
	}
	return r
}
func TestDomainWorkerNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_DOMAIN_WORKER_TEST") != "1" {
		if err := exec.Command("unshare", "-Urnm", "true").Run(); err != nil {
			t.Skip("user/network/mount namespaces unavailable")
		}
		for _, tool := range []string{"ip", "nft", "nsenter", "setpriv"} {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skip(tool + " unavailable")
			}
		}
		exe, _ := os.Executable()
		// Match the broker's systemd NoNewPrivileges setting. Without it a
		// bounding-only launcher can appear correct while retaining privileges
		// when used by the actual service.
		c := exec.Command("unshare", "-Urnm", "setpriv", "--no-new-privs", "--", exe, "-test.run=^TestDomainWorkerNamespace$", "-test.v")
		c.Env = append(os.Environ(), "OMNILINK_DOMAIN_WORKER_TEST=1")
		b, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	root := t.TempDir()
	registry, err := netns.Open(filepath.Join(root, "pins"))
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	var references []netns.Ref
	defer func() {
		for _, ref := range references {
			if err := registry.Remove(ref); err != nil {
				t.Error(err)
			}
		}
	}()
	type instance struct {
		ref      netns.Ref
		process  *Process
		config   WorkerConfig
		txn      network.TransactionRef
		endpoint packet.Endpoint
		packets  chan []byte
		lease    time.Time
	}
	start := func(domain string) *instance {
		ref, err := registry.Create(ctx, netns.Scope{Network: "network", Node: "node", Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		references = append(references, ref)
		c := WorkerConfig{Reference: ref, StateDirectory: filepath.Join(root, domain), ConfirmSeconds: 30}
		p, err := StartWorker(ctx, registry, c, filepath.Join(root, "rpc"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		r := domainRequest(t, ref)
		var plan network.Plan
		if err = p.Client.Call(ctx, "plan", r, &plan); err != nil {
			t.Fatal(err)
		}
		var status network.Status
		if err = p.Client.Call(ctx, "apply", plan, &status); err != nil {
			t.Fatal(err)
		}
		i := &instance{ref: ref, process: p, config: c, txn: network.TransactionRef{Owner: r.Owner, Transaction: status.Transaction}, packets: make(chan []byte, 16)}
		i.lease = time.Now().Add(network.MaxGuardLease)
		if err = p.Client.Call(ctx, "lease", network.GuardLease{TransactionRef: i.txn, Until: i.lease}, nil); err != nil {
			t.Fatal(err)
		}
		if err = p.Client.Call(ctx, "confirm", i.txn, nil); err != nil {
			t.Fatal(err)
		}
		i.endpoint, err = p.Client.Attach(ctx, ctx, AttachRequest{TransactionRef: i.txn, Interface: "ol-domain"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { i.endpoint.Close() })
		go func() {
			for {
				b, e := i.endpoint.ReadPacket()
				if e != nil {
					close(i.packets)
					return
				}
				select {
				case i.packets <- b:
				case <-ctx.Done():
					return
				}
			}
		}()
		return i
	}
	red, blue := start("red"), start("blue")
	wrong := red.process.Client
	wrong.Reference = blue.ref
	if err = wrong.Call(ctx, "status", nil, nil); err == nil {
		t.Fatal("cross-domain reference accepted")
	}
	if _, err = red.process.Client.Attach(ctx, ctx, AttachRequest{TransactionRef: red.txn, Interface: "ol-domain"}); err == nil {
		t.Fatal("duplicate TUN attachment accepted")
	}
	for _, i := range []*instance{red, blue} {
		bad := domainRequest(t, i.ref)
		bad.Owner.Network = "foreign"
		if err = i.process.Client.Call(ctx, "plan", bad, nil); err == nil {
			t.Fatal("foreign authority accepted")
		}
	}
	exe, _ := os.Executable()
	inNS := func(ref netns.Ref, args ...string) *exec.Cmd {
		f, e := registry.Namespace(ref)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { f.Close() })
		c := exec.CommandContext(ctx, "nsenter", append([]string{"--net=/proc/self/fd/3", "--", exe}, args...)...)
		c.ExtraFiles = []*os.File{f}
		return c
	}
	for _, i := range []*instance{red, blue} {
		c := inNS(i.ref, "-domain-udp", i.ref.Scope.Domain)
		stdout, e := c.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e = c.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		ready := make([]byte, 6)
		if _, e = stdout.Read(ready); e != nil || string(ready) != "ready\n" {
			t.Fatal("UDP readiness", e, string(ready))
		}
	}
	traffic := func(i *instance, allowed bool) {
		t.Helper()
		for _, pair := range [][2]string{{"10.42.0.2", "10.42.0.1"}, {"fd42::2", "fd42::1"}} {
			if err = i.endpoint.WritePacket(testDatagram(pair[0], pair[1], []byte("same-five-tuple"))); err != nil {
				if !allowed {
					return
				}
				t.Fatal(err)
			}
			select {
			case b, ok := <-i.packets:
				if !allowed {
					if ok {
						t.Fatalf("revoked packet escaped: %x", b)
					}
					return
				}
				flow, valid := packet.ParseNative(b)
				if !ok || !valid || flow.Source.String() != pair[1] || !strings.HasSuffix(string(b), i.ref.Scope.Domain) {
					t.Fatalf("wrong domain return: %x %+v", b, flow)
				}
			case <-time.After(time.Second):
				if allowed {
					t.Fatal("authorized domain packet missing")
				}
			}
		}
	}
	traffic(red, true)
	traffic(blue, true)
	// A forged source must not obtain even a local kernel/server reply.
	if err = red.endpoint.WritePacket(testDatagram("10.42.0.99", "10.42.0.1", []byte("spoof"))); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-red.packets:
		t.Fatalf("source spoof reply: %x", b)
	case <-time.After(100 * time.Millisecond):
	}
	for _, i := range []*instance{red, blue} {
		target := "10.42.0.2"
		if i == blue {
			target = "10.42.0.3"
		}
		dns := DNSUpdate{TransactionRef: i.txn, Address: "127.0.0.1:19053", Until: i.lease.Add(-time.Second), Names: map[string][]netip.Addr{"same.mesh.": {netip.MustParseAddr(target)}}}
		if err = i.process.Client.Call(ctx, "dns", dns, nil); err != nil {
			t.Fatal(err)
		}
		if b, e := inNS(i.ref, "-domain-dns", "present", target).CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, b)
		}
		dns.Names["same.mesh."] = []netip.Addr{netip.MustParseAddr("10.42.0.99")}
		if err = i.process.Client.Call(ctx, "dns", dns, nil); err == nil {
			t.Fatal("unauthorized DNS target")
		}
	}
	// Recover closes the active TUN channel first. The other domain retains the
	// identical addresses, interface, route table and conntrack tuple.
	if err = red.process.Client.Call(ctx, "recover", red.txn, nil); err != nil {
		t.Fatal(err)
	}
	traffic(blue, true)
	if _, err = red.process.Client.Attach(ctx, ctx, AttachRequest{TransactionRef: red.txn, Interface: "ol-domain"}); err == nil {
		t.Fatal("stale transaction attached")
	}
	// A killed worker loses packet/DNS authorization; the confirmed kernel
	// intent remains recoverable by the exact same namespace generation.
	blue.process.cmd.Process.Kill()
	<-blue.process.done
	blue.endpoint.Close()
	restarted, err := StartWorker(ctx, registry, blue.config, filepath.Join(root, "rpc"))
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	var snapshot struct {
		Transactions []network.Status `json:"transactions"`
	}
	if err = restarted.Client.Call(ctx, "status", nil, &snapshot); err != nil || len(snapshot.Transactions) != 1 || snapshot.Transactions[0].Transaction != blue.txn.Transaction {
		t.Fatal("restart lost ownership", err, snapshot)
	}
	if err = restarted.Client.Call(ctx, "dns", DNSUpdate{TransactionRef: blue.txn, Address: "127.0.0.1:19053", Until: time.Now().Add(time.Second), Names: map[string][]netip.Addr{}}, nil); err == nil {
		t.Fatal("restart revived DNS lease")
	}
	if err = restarted.Client.Call(ctx, "recover", blue.txn, nil); err != nil {
		t.Fatal(err)
	}
	t.Log("real isolated dual-stack TUN/UDP, fenced IPC, DNS scope, source validation, independent cleanup and killed-worker recovery passed")
}

func testDatagram(srcText, dstText string, payload []byte) []byte {
	src, dst := netip.MustParseAddr(srcText), netip.MustParseAddr(dstText)
	h := 20
	if src.Is6() {
		h = 40
	}
	b := make([]byte, h+8+len(payload))
	if src.Is4() {
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[8] = 64
		b[9] = 17
		s, d := src.As4(), dst.As4()
		copy(b[12:16], s[:])
		copy(b[16:20], d[:])
		binary.BigEndian.PutUint16(b[10:12], testChecksum(b[:20]))
	} else {
		b[0] = 0x60
		b[6] = 17
		b[7] = 64
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		s, d := src.As16(), dst.As16()
		copy(b[8:24], s[:])
		copy(b[24:40], d[:])
	}
	binary.BigEndian.PutUint16(b[h:h+2], 21000)
	binary.BigEndian.PutUint16(b[h+2:h+4], 18080)
	binary.BigEndian.PutUint16(b[h+4:h+6], uint16(len(b)-h))
	copy(b[h+8:], payload)
	sum := packet.TransportChecksum(b, h)
	if sum == 0 {
		sum = 65535
	}
	binary.BigEndian.PutUint16(b[h+6:h+8], sum)
	return b
}
func testChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&65535 + sum>>16
	}
	return ^uint16(sum)
}
