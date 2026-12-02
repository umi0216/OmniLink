//go:build linux

package netdomain

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"testing"
	"time"
)

func TestDomainManagerNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_DOMAIN_MANAGER_TEST") != "1" {
		if err := exec.Command("unshare", "-Urnm", "true").Run(); err != nil {
			t.Skip("user/network/mount namespaces unavailable")
		}
		for _, tool := range []string{"ip", "nft", "nsenter", "setpriv"} {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skip(tool + " unavailable")
			}
		}
		exe, _ := os.Executable()
		c := exec.Command("unshare", "-Urnm", exe, "-test.run=^TestDomainManagerNamespace$", "-test.v")
		c.Env = append(os.Environ(), "OMNILINK_DOMAIN_MANAGER_TEST=1")
		b, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		t.Log(string(b))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	root := t.TempDir()
	c := ManagerConfig{Socket: filepath.Join(root, "rpc"), StateDirectory: filepath.Join(root, "state"), ConfirmSeconds: 30}
	// A production daemon must refuse a transient mount namespace. The
	// isolated test exercises the exact handler/registry underneath separately.
	if err := RunManager(ctx, c); err == nil {
		t.Fatal("transient mount namespace accepted")
	}
	registry, err := netns.Open(filepath.Join(c.StateDirectory, "pins"))
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	defer func() {
		for _, e := range registry.Entries() {
			if err := registry.Remove(e.Reference); err != nil {
				t.Error(err)
			}
		}
	}()
	m := &domainManager{ctx: ctx, config: c, registry: registry, workers: map[string]*managedWorker{}}
	defer m.close()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: m.handler(), ReadHeaderTimeout: time.Second}
	go s.Serve(rootListener{l})
	defer s.Close()
	scope := netns.Scope{Network: "network", Node: "node", Domain: "red"}
	var ref netns.Ref
	if err = Manage(ctx, c.Socket, "create", scope, &ref); err != nil {
		t.Fatal(err)
	}
	var duplicate netns.Ref
	if err = Manage(ctx, c.Socket, "create", scope, &duplicate); err != nil || duplicate != ref {
		t.Fatal("non-idempotent create", err)
	}
	client := Client{Socket: c.Socket, Reference: ref, ViaManager: true}
	var plan network.Plan
	if err = client.Call(ctx, "plan", domainRequest(t, ref), &plan); err != nil {
		t.Fatal(err)
	}
	var status network.Status
	if err = client.Call(ctx, "apply", plan, &status); err != nil {
		t.Fatal(err)
	}
	txn := network.TransactionRef{Owner: status.Owner, Transaction: status.Transaction}
	if err = Manage(ctx, c.Socket, "remove", ref, nil); err == nil {
		t.Fatal("namespace removed with active resources")
	}
	if err = client.Call(ctx, "lease", network.GuardLease{TransactionRef: txn, Until: time.Now().Add(10 * time.Second)}, nil); err != nil {
		t.Fatal(err)
	}
	ep, err := client.Attach(ctx, ctx, AttachRequest{TransactionRef: txn, Interface: "ol-domain"})
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	if err = client.Call(ctx, "recover", txn, nil); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(c.StateDirectory, "pins", ref.Scope.Key(), "external-note")
	if err = os.WriteFile(foreign, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = Manage(ctx, c.Socket, "remove", ref, nil); err == nil {
		t.Fatal("removed unknown namespace-directory contents")
	}
	if _, err = os.Stat(foreign); err != nil {
		t.Fatal("foreign file removed", err)
	}
	if err = os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	if err = Manage(ctx, c.Socket, "remove", ref, nil); err != nil {
		t.Fatal(err)
	}
	if err = client.Call(ctx, "status", nil, nil); err == nil {
		t.Fatal("deleted generation served")
	}
	var replacement netns.Ref
	if err = Manage(ctx, c.Socket, "create", scope, &replacement); err != nil {
		t.Fatal(err)
	}
	if replacement.Generation == ref.Generation {
		t.Fatal("namespace generation reused")
	}
	if err = client.Call(ctx, "plan", domainRequest(t, ref), nil); err == nil {
		t.Fatal("old generation changed replacement")
	}
	if err = Manage(ctx, c.Socket, "remove", replacement, nil); err != nil {
		t.Fatal(err)
	}
	t.Log("root broker lifecycle, generation-fenced forwarding, live packet upgrade, safe removal and replacement passed")
}
