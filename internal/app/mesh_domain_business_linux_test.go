//go:build linux

package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/platform/netdomain"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"stunturn/internal/security"
	"sync"
	"testing"
	"time"
)

func runDomainBusinessChild() bool {
	if len(os.Args) < 3 {
		return false
	}
	if os.Args[1] == "-domain-app-server" {
		label := os.Args[2]
		for _, host := range []string{"10.247.0.1", "fd42:247::1"} {
			address := net.JoinHostPort(host, "8080")
			tcp, err := net.Listen("tcp", address)
			if err != nil {
				panic(err)
			}
			go http.Serve(tcp, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Connection", "close")
				w.Write([]byte(label))
			}))
			udp, err := net.ListenPacket("udp", address)
			if err != nil {
				panic(err)
			}
			go func() {
				b := make([]byte, 512)
				for {
					_, peer, err := udp.ReadFrom(b)
					if err != nil {
						return
					}
					udp.WriteTo([]byte(label), peer)
				}
			}()
		}
		fmt.Println("ready")
		select {}
	}
	if len(os.Args) > 4 && os.Args[1] == "-domain-app-query" {
		target, label, protocol := os.Args[2], os.Args[3], os.Args[4]
		var body []byte
		var err error
		if protocol == "tcp" {
			transport := &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, DisableKeepAlives: true}
			client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
			var resp *http.Response
			resp, err = client.Get("http://" + net.JoinHostPort(target, "8080"))
			if err == nil {
				body, err = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
			transport.CloseIdleConnections()
		} else {
			local := "10.247.0.2"
			if net.ParseIP(target).To4() == nil {
				local = "fd42:247::2"
			}
			var conn *net.UDPConn
			conn, err = net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(local), Port: 21000}, &net.UDPAddr{IP: net.ParseIP(target), Port: 8080})
			if err == nil {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, err = conn.Write([]byte("identical-tuple"))
				if err == nil {
					b := make([]byte, 128)
					var n int
					n, err = conn.Read(b)
					body = b[:n]
				}
			}
		}
		if err != nil || string(body) != label {
			fmt.Fprintln(os.Stderr, "domain query", err, string(body))
			os.Exit(1)
		}
		return true
	}
	return false
}

func TestIsolatedMeshWireGuardBusinessAndRevocation(t *testing.T) {
	if os.Getenv("OMNILINK_ISOLATED_MESH_TEST") != "1" {
		if err := exec.Command("unshare", "-Urnmpf", "--mount-proc", "true").Run(); err != nil {
			t.Skip("isolated PID/mount/network namespaces unavailable")
		}
		for _, tool := range []string{"ip", "nft", "nsenter", "setpriv"} {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skip(tool + " unavailable")
			}
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urnmpf", "--mount-proc", exe, "-test.run=^TestIsolatedMeshWireGuardBusinessAndRevocation$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_ISOLATED_MESH_TEST=1")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	if err := exec.Command("ip", "link", "set", "lo", "up").Run(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	root := t.TempDir()
	socket := filepath.Join(root, "broker", "rpc")
	managerCtx, stopManager := context.WithCancel(ctx)
	managerDone := make(chan error, 1)
	go func() {
		managerDone <- netdomain.RunManager(managerCtx, netdomain.ManagerConfig{Socket: socket, StateDirectory: filepath.Join(root, "state"), ConfirmSeconds: 30})
	}()
	for until := time.Now().Add(5 * time.Second); ; {
		if netdomain.Manage(ctx, socket, "list", nil, nil) == nil {
			break
		}
		select {
		case err := <-managerDone:
			t.Fatal(err)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("domain manager did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	run, stop := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		stop()
		workers.Wait()
		var list struct {
			Domains []struct {
				Reference netns.Ref `json:"reference"`
			} `json:"domains"`
		}
		if err := netdomain.Manage(context.Background(), socket, "list", nil, &list); err != nil {
			t.Error(err)
		}
		for _, entry := range list.Domains {
			client := netdomain.Client{Socket: socket, Reference: entry.Reference, ViaManager: true}
			var status struct {
				Transactions []network.Status `json:"transactions"`
			}
			if err := client.Call(context.Background(), "status", nil, &status); err != nil {
				t.Error(err)
			}
			for _, s := range status.Transactions {
				if err := client.Call(context.Background(), "recover", network.TransactionRef{Owner: s.Owner, Transaction: s.Transaction}, nil); err != nil {
					t.Error(err)
				}
			}
			if err := netdomain.Manage(context.Background(), socket, "remove", entry.Reference, nil); err != nil {
				t.Error(err)
			}
		}
		stopManager()
		if err := <-managerDone; err != nil {
			t.Error(err)
		}
	}()
	s := &resourceState{Schema: 5, Network: "isolated-business"}
	nodes := []*ClientManager{managerFixture(t), managerFixture(t)}
	for i, m := range nodes {
		m.identity.NodeID = []string{"provider", "consumer"}[i]
		m.config.NetworkSocket = socket
		m.meshDomains = map[string]*nativeMesh{}
	}
	for _, domain := range []string{"red", "blue"} {
		for i, m := range nodes {
			a := testSourceAllocation(s.Network, m.snapshot().NodeID, []string{"10.247.0.1/32", "10.247.0.2/32"}[i], []string{"fd42:247::1/128", "fd42:247::2/128"}[i])
			a.RoutingDomain = domain
			s.Addresses = append(s.Addresses, a)
			c := meshConfig{Isolated: true, Enabled: true, AutoConnect: true, Network: s.Network, Ownership: model.SourceAuthorization{RoutingDomain: domain, Allocations: []model.ResourceRef{a.Ref}, Prefixes: a.Prefixes}, Addresses: a.Prefixes, Interface: "ol-mesh", Table: 24500, Profile: connectivity.NativeWireGuardProfile, Path: "direct", Networks: []string{"tcp", "udp", "icmp"}, Ports: model.PortSet{All: true}, DNS: "127.0.0.1:1053"}
			n := &nativeMesh{Config: c, status: "stopped"}
			m.meshDomains[meshDomainKey(s.Network, domain)] = n
			service := m.meshService(c)
			def, err := publishedDefinition(s.Network, m.snapshot().NodeID, service)
			if err != nil {
				t.Fatal(err)
			}
			s.Services = append(s.Services, publishedService{Definition: def, Local: service})
			m.peering.services = append(m.peering.services, service)
		}
		index := len(s.Services) - 2
		source := nodes[1].meshDomains[meshDomainKey(s.Network, domain)].config().Ownership
		grant, err := createResourceGrant(s, grantRequest{ID: security.RandomID(), Service: s.Services[index].Definition.Ref, Consumer: "consumer", Sources: &source})
		if err != nil {
			t.Fatal(err)
		}
		s.Grants = append(s.Grants, grant)
	}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	for _, m := range nodes {
		m.acceptResourceView(s, time.Now().Add(90*time.Second))
		for _, n := range m.meshRuntimes() {
			if n == m.native {
				continue
			}
			if err := m.meshBindings(n.config()); err != nil {
				t.Fatal(err)
			}
			workers.Add(1)
			go func() { defer workers.Done(); m.maintainMeshRuntime(run, n) }()
		}
	}
	ready := func(domain string) bool {
		for _, m := range nodes {
			n := m.meshDomains[meshDomainKey(s.Network, domain)]
			n.mu.Lock()
			ok := n.router != nil
			n.mu.Unlock()
			if !ok {
				return false
			}
		}
		return true
	}
	for until := time.Now().Add(20 * time.Second); !ready("red") || !ready("blue"); {
		if time.Now().After(until) {
			for _, m := range nodes {
				for _, n := range m.meshRuntimes() {
					n.mu.Lock()
					t.Log(n.Config.Ownership.RoutingDomain, n.error)
					n.mu.Unlock()
				}
			}
			t.Fatal("domain routers not ready")
		}
		time.Sleep(30 * time.Millisecond)
	}
	for _, grant := range s.Grants {
		id := meshBindingID(s.Network, "consumer", grant.Ref)
		nodes[1].bindings.mu.Lock()
		var binding model.AccessBinding
		for _, b := range nodes[1].bindings.disk.Bindings {
			if b.Ref.ID == id {
				binding = b
			}
		}
		nodes[1].bindings.mu.Unlock()
		p, err := resourceRule(s, binding)
		if err != nil {
			t.Fatal(err)
		}
		a, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		b, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		ka, _ := connectivity.NewKey()
		kb, _ := connectivity.NewKey()
		for i, wire := range []*nativeTestDatagrams{{a, b.LocalAddr()}, {b, a.LocalAddr()}} {
			m := nodes[i]
			m.peering.mu.Lock()
			m.peering.rules[p.ID] = p
			m.peering.mu.Unlock()
			key, remote := ka, kb.Public()
			if i == 1 {
				key, remote = kb, ka.Public()
			}
			setup, done := context.WithTimeout(run, 20*time.Second)
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer done()
				_ = m.serveNativeWireGuard(run, setup, done, p, i == 0, wire, key, remote, func() *connectivity.Path {
					return &connectivity.Path{Kind: "direct", Carrier: "UDP", Security: "WireGuard"}
				})
			}()
		}
	}
	for until := time.Now().Add(20 * time.Second); ; {
		joined := true
		for _, m := range nodes {
			for _, n := range m.meshRuntimes() {
				if n == m.native {
					continue
				}
				n.mu.Lock()
				joined = joined && n.router != nil && n.router.Links() == 1
				n.mu.Unlock()
			}
		}
		if joined {
			break
		}
		if time.Now().After(until) {
			t.Fatal("domain WireGuard sessions not attached")
		}
		time.Sleep(20 * time.Millisecond)
	}
	exe, _ := os.Executable()
	inDomain := func(m *ClientManager, domain string, args ...string) *exec.Cmd {
		ref := m.meshDomains[meshDomainKey(s.Network, domain)].domainRef()
		if ref == nil {
			t.Fatal("namespace reference missing")
		}
		f, err := os.Open(filepath.Join(root, "state", "pins", ref.Scope.Key(), "net"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		cmd := exec.CommandContext(ctx, "nsenter", append([]string{"--net=/proc/self/fd/3", "--", exe}, args...)...)
		cmd.ExtraFiles = []*os.File{f}
		return cmd
	}
	for _, domain := range []string{"red", "blue"} {
		cmd := inDomain(nodes[0], domain, "-domain-app-server", domain)
		pipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		b := make([]byte, 6)
		if _, err = io.ReadFull(pipe, b); err != nil || string(b) != "ready\n" {
			t.Fatal("server startup", err)
		}
	}
	query := func(domain, target, protocol string) error {
		b, err := inDomain(nodes[1], domain, "-domain-app-query", target, domain, protocol).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, b)
		}
		return nil
	}
	for _, domain := range []string{"red", "blue"} {
		for _, target := range []string{"10.247.0.1", "fd42:247::1"} {
			for _, protocol := range []string{"tcp", "udp"} {
				if err := query(domain, target, protocol); err != nil {
					t.Fatal(domain, target, protocol, err)
				}
			}
		}
	}
	s.Grants[0].Enabled = false
	for _, m := range nodes {
		m.acceptResourceView(s, time.Now().Add(90*time.Second))
	}
	if err := query("red", "10.247.0.1", "tcp"); err == nil {
		t.Fatal("revoked domain remained reachable")
	}
	if err := query("blue", "10.247.0.1", "tcp"); err != nil {
		t.Fatal("other domain interrupted", err)
	}
	if err := query("blue", "fd42:247::1", "udp"); err != nil {
		t.Fatal("other IPv6 domain interrupted", err)
	}
	t.Log("real dual-stack TCP/UDP over WireGuard with overlapping namespace addresses and per-domain revocation passed")
}
