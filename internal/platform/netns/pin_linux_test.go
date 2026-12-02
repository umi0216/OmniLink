//go:build linux

package netns

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/ti-mo/conntrack"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/transport/meshdns"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "-role" && os.Args[2] == "network-domain-seed" {
		if RunSeed() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) > 2 && os.Args[1] == "-netns-registry" {
		r, err := Open(os.Args[2])
		if err != nil {
			panic(err)
		}
		ref, err := r.Create(context.Background(), Scope{"test", "node", "process-restart"})
		if err != nil {
			panic(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(ref); err != nil {
			panic(err)
		}
		time.Sleep(time.Hour)
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "-netns-ct" {
		namespaceTestConntrack(os.Args[2])
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "-netns-worker" {
		namespaceTestWorker(os.Args[2])
		return
	}
	if len(os.Args) > 3 && os.Args[1] == "-netns-query" {
		namespaceTestQuery(os.Args[2], os.Args[3])
		return
	}
	os.Exit(m.Run())
}
func namespaceTestWorker(label string) {
	go func() {
		_ = meshdns.ServeDNS(context.Background(), "127.0.0.1:19053", func(string) []netip.Addr {
			ip := "10.42.0.1"
			if label == "blue" {
				ip = "10.42.0.2"
			}
			return []netip.Addr{netip.MustParseAddr(ip)}
		})
	}()
	for _, address := range []string{"10.42.0.1:19054", "[fd42::1]:19054"} {
		c, err := net.ListenPacket("udp", address)
		if err != nil {
			panic(err)
		}
		go func(c net.PacketConn) {
			defer c.Close()
			b := make([]byte, 128)
			for {
				_, peer, err := c.ReadFrom(b)
				if err != nil {
					return
				}
				c.WriteTo([]byte(label), peer)
			}
		}(c)
	}
	for end := time.Now().Add(time.Second); ; {
		c, err := net.DialTimeout("tcp", "127.0.0.1:19053", 50*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(end) {
			panic("DNS not ready")
		}
		time.Sleep(time.Millisecond)
	}
	fmt.Println("ready")
	select {}
}
func namespaceTestQuery(address, kind string) {
	local := "10.42.0.1"
	if address[0] == '[' {
		local = "fd42::1"
	}
	var laddr *net.UDPAddr
	if kind != "dns" {
		laddr = &net.UDPAddr{IP: net.ParseIP(local), Port: 21000}
	}
	target, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		panic(err)
	}
	c, err := net.DialUDP("udp", laddr, target)
	if err != nil {
		panic(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	payload := []byte("query")
	if kind == "dns" {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 71}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("same.mesh."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		payload, _ = q.Pack()
	}
	if _, err = c.Write(payload); err != nil {
		panic(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		panic(err)
	}
	if kind == "dns" {
		var q dnsmessage.Message
		if q.Unpack(buf[:n]) != nil || len(q.Answers) != 1 {
			panic("DNS answer")
		}
		fmt.Print(netip.AddrFrom4(q.Answers[0].Body.(*dnsmessage.AResource).A))
		return
	}
	fmt.Print(string(buf[:n]))
}
func inNamespace(ctx context.Context, f *os.File, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, "nsenter", append([]string{"--net=/proc/self/fd/3", "--"}, args...)...)
	c.ExtraFiles = []*os.File{f}
	return c
}
func TestPersistentNamespacePins(t *testing.T) {
	if os.Getenv("OMNILINK_NETNS_PIN_TEST") != "1" {
		if err := exec.Command("unshare", "-Urnm", "true").Run(); err != nil {
			t.Skip("isolated root namespaces unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urnm", exe, "-test.run=^TestPersistentNamespacePins$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_NETNS_PIN_TEST=1")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	// Never create bind mounts in the development machine's mount namespace.
	a, _ := os.Stat("/proc/self/ns/mnt")
	b, _ := os.Stat("/proc/1/ns/mnt")
	if b != nil && os.SameFile(a, b) {
		t.Fatal("test requires private mounts")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// A real killed process releases its lock but must not destroy the pin.
	exe, _ := os.Executable()
	crashDir := filepath.Join(t.TempDir(), "process-registry")
	process := exec.CommandContext(ctx, exe, "-netns-registry", crashDir)
	output, err := process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = process.Start(); err != nil {
		t.Fatal(err)
	}
	var crashed Ref
	if err = json.NewDecoder(output).Decode(&crashed); err != nil {
		process.Process.Kill()
		process.Wait()
		t.Fatal(err)
	}
	process.Process.Kill()
	process.Wait()
	resumed, err := Open(crashDir)
	if err != nil {
		t.Fatal(err)
	}
	refFile, err := resumed.Namespace(crashed)
	if err != nil {
		t.Fatal("process death lost namespace", err)
	}
	refFile.Close()
	if err = resumed.Remove(crashed); err != nil {
		t.Fatal(err)
	}
	resumed.Close()
	dir := filepath.Join(t.TempDir(), "registry")
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { r.Close() }()
	if _, err = Open(dir); err == nil {
		t.Fatal("concurrent registry opened")
	}
	// A journal write failure must not leave an unpublished pin that prevents
	// a safe retry, nor make an uncommitted namespace available to callers.
	if err = os.Mkdir(filepath.Join(dir, "registry.json"), 0700); err != nil {
		t.Fatal(err)
	}
	failedScope := Scope{"test", "node", "disk-failure"}
	if _, err = r.Create(ctx, failedScope); err == nil {
		t.Fatal("journal failure ignored")
	}
	if _, err = os.Stat(filepath.Dir(r.path(failedScope.Key()))); !os.IsNotExist(err) {
		t.Fatal("uncommitted marker leaked", err)
	}
	if err = os.Remove(filepath.Join(dir, "registry.json")); err != nil {
		t.Fatal(err)
	}
	recovered, err := r.Create(ctx, failedScope)
	if err != nil {
		t.Fatal("failed create could not retry", err)
	}
	if err = r.Remove(recovered); err != nil {
		t.Fatal(err)
	}
	refs := []Ref{}
	files := []*os.File{}
	for _, name := range []string{"red", "blue"} {
		ref, err := r.Create(ctx, Scope{"test", "node", name})
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
		f, err := r.Namespace(ref)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		defer f.Close()
		again, err := r.Create(ctx, ref.Scope)
		if err != nil || again != ref {
			t.Fatal("create not idempotent", err)
		}
		for _, args := range [][]string{{"ip", "link", "set", "lo", "up"}, {"ip", "addr", "add", "10.42.0.1/32", "dev", "lo"}, {"ip", "-6", "addr", "add", "fd42::1/128", "dev", "lo"}} {
			if b, err := inNamespace(ctx, f, args...).CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, b)
			}
		}

		for _, args := range [][]string{{"nft", "add", "table", "inet", "scopecheck"}, {"nft", "add", "chain", "inet", "scopecheck", "test", "{ type filter hook output priority 0; policy accept; }"}, {"nft", "add", "rule", "inet", "scopecheck", "test", "ct", "state", "new", "counter"}} {
			if b, err := inNamespace(ctx, f, args...).CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, b)
			}
		}
	}
	da, ia, _ := namespaceStat(files[0])
	db, ib, _ := namespaceStat(files[1])
	if da == db && ia == ib {
		t.Fatal("scopes share namespace")
	}
	// Simulate a crash after pinning but before committing the live phase.
	pending := r.records[refs[0].Scope.Key()]
	pending.Phase = "pending"
	if err = r.save(refs[0].Scope.Key(), &pending); err != nil {
		t.Fatal(err)
	}
	r.Close()
	r, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := r.Create(ctx, refs[0].Scope)
	if err != nil || completed != refs[0] {
		t.Fatal("pending pin not recovered", err)
	}
	r.Close()
	r, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		f, err := r.Namespace(ref)
		if err != nil {
			t.Fatal("restart lost pin", err)
		}
		f.Close()
	}
	for i, name := range []string{"red", "blue"} {
		workerCtx, stop := context.WithCancel(ctx)
		cmd := inNamespace(workerCtx, files[i], exe, "-netns-worker", name)
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { stop(); cmd.Wait() }()
		scan := bufio.NewScanner(output)
		if !scan.Scan() || scan.Text() != "ready" {
			t.Fatal("worker unavailable")
		}
	}
	for i, name := range []string{"red", "blue"} {
		for _, address := range []string{"10.42.0.1:19054", "[fd42::1]:19054"} {
			b, err := inNamespace(ctx, files[i], exe, "-netns-query", address, "udp").CombinedOutput()
			if err != nil || string(b) != name {
				t.Fatal("overlapping UDP isolation failed", name, string(b), err)
			}
		}
		expected := []string{"10.42.0.1", "10.42.0.2"}[i]
		b, err := inNamespace(ctx, files[i], exe, "-netns-query", "127.0.0.1:19053", "dns").CombinedOutput()
		if err != nil || string(b) != expected {
			t.Fatal("DNS crossed domain", string(b), err)
		}
	}
	for i := range files {
		b, err := inNamespace(ctx, files[i], exe, "-netns-ct", "list").CombinedOutput()
		if err != nil || string(b) != "2" {
			t.Fatal("missing independent conntrack entries", i, string(b), err)
		}
	}
	if b, err := inNamespace(ctx, files[0], exe, "-netns-ct", "delete").CombinedOutput(); err != nil || string(b) != "2" {
		t.Fatal("conntrack deletion", string(b), err)
	}
	for i, expected := range []string{"0", "2"} {
		b, err := inNamespace(ctx, files[i], exe, "-netns-ct", "list").CombinedOutput()
		if err != nil || string(b) != expected {
			t.Fatal("conntrack cleanup crossed namespace", i, string(b), err)
		}
	}
	// Pins can be released without killing another process's namespace or its
	// services. A later generation cannot accept the old namespace reference.
	if err = r.Remove(refs[0]); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Namespace(refs[0]); err == nil {
		t.Fatal("removed generation accepted")
	}
	response, err := inNamespace(ctx, files[1], exe, "-netns-query", "10.42.0.1:19054", "udp").CombinedOutput()
	if err != nil || string(response) != "blue" {
		t.Fatal("other namespace disrupted")
	}
	next, err := r.Create(ctx, refs[0].Scope)
	if err != nil || next.Generation == refs[0].Generation {
		t.Fatal("generation reused", err)
	}
	if _, err = r.Namespace(refs[0]); err == nil {
		t.Fatal("stale ref revived")
	}
	if err = r.Remove(next); err != nil {
		t.Fatal(err)
	}
	// A removed mount in the same boot is a conflict, never a silent recreate.
	if err = unix.Unmount(r.path(refs[1].Scope.Key()), unix.MNT_DETACH); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Create(ctx, refs[1].Scope); err == nil {
		t.Fatal("missing live namespace recreated")
	}
	if err = r.Remove(refs[1]); err == nil {
		t.Fatal("changed namespace silently removed")
	}
	if err = unix.Mount(fmt.Sprintf("/proc/self/fd/%d", files[0].Fd()), r.path(refs[1].Scope.Key()), "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Namespace(refs[1]); err == nil {
		t.Fatal("foreign namespace inode accepted")
	}
	if err = r.Remove(refs[1]); err == nil {
		t.Fatal("foreign namespace removed")
	}
	if err = unix.Unmount(r.path(refs[1].Scope.Key()), unix.MNT_DETACH); err != nil {
		t.Fatal(err)
	}
	// Reboot simulation: only the verified underlying marker remains. A fresh
	// generation is required, while the old reference stays invalid.
	r.boot = "simulated-new-boot"
	renewed, err := r.Create(ctx, refs[1].Scope)
	if err != nil || renewed.Generation == refs[1].Generation {
		t.Fatal("reboot did not fence old generation", err)
	}
	if _, err = r.Namespace(refs[1]); err == nil {
		t.Fatal("old boot reference revived")
	}
	if err = r.Remove(renewed); err != nil {
		t.Fatal(err)
	}

}

// This dump/delete is confined to the test's disposable namespaces and exact
// test tuple. Production cleanup continues to use Network Manager ownership.
func namespaceTestConntrack(action string) {
	c, err := conntrack.Dial(nil)
	if err != nil {
		panic(err)
	}
	defer c.Close()
	flows, err := c.Dump(nil)
	if err != nil {
		panic(err)
	}
	count := 0
	for _, f := range flows {
		if f.TupleOrig.Proto.Protocol == 17 && f.TupleOrig.Proto.SourcePort == 21000 && f.TupleOrig.Proto.DestinationPort == 19054 {
			count++
			if action == "delete" {
				if err = c.Delete(f); err != nil {
					panic(err)
				}
			}
		}
	}
	fmt.Print(count)
}
