//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Opt-in integration runs only in an isolated root network namespace. Unlike
// user namespaces, this permits the helper to chown its socket to a real UID.
func TestServerFirewallHelperProcess(t *testing.T) {
	path := os.Getenv("OMNILINK_FIREWALL_HELPER_CHILD")
	if path == "" {
		t.Skip("helper subprocess only")
	}
	if !hostPrivateTest(t) {
		t.Fatal("private namespace required")
	}
	var c HelperConfig
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &c); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()
	if e = RunHelper(ctx, c); e != nil {
		t.Fatal(e)
	}
}
func TestServerFirewallHelperLifecycle(t *testing.T) {
	if os.Getenv("OMNILINK_SERVER_HELPER_QA") != "1" {
		t.Skip("requires isolated root helper QA")
	}
	if os.Geteuid() != 0 || !hostPrivateTest(t) {
		t.Fatal("isolated root namespace required")
	}
	dir := t.TempDir()
	c := HelperConfig{ServiceUID: 65534, ServiceGID: 65534, Socket: filepath.Join(dir, "run", "control.sock"), StateDirectory: filepath.Join(dir, "state"), ConfirmSeconds: 30, AllowServerFirewall: true, FirewallConfirmSeconds: 30}
	path := filepath.Join(dir, "config.json")
	b, _ := json.Marshal(c)
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	var child *exec.Cmd
	var log bytes.Buffer
	stop := func(kill bool) {
		t.Helper()
		if child == nil {
			return
		}
		if kill {
			child.Process.Kill()
		} else {
			child.Process.Signal(syscall.SIGTERM)
		}
		e := child.Wait()
		child = nil
		if !kill && e != nil {
			t.Fatalf("helper stop: %v %s", e, log.String())
		}
	}
	defer func() { stop(true) }()
	request := func(action string, v any, out any) {
		t.Helper()
		method := "GET"
		var body []byte
		if v != nil {
			method = "POST"
			body, _ = json.Marshal(v)
		}
		code, data, e := Forward(context.Background(), c.Socket, method, action, bytes.NewReader(body))
		if e != nil || code != 200 {
			t.Fatalf("%s: %d %v %s", action, code, e, data)
		}
		if out != nil {
			if e = json.Unmarshal(data, out); e != nil {
				t.Fatal(e)
			}
		}
	}
	status := func() ServerFirewallStatus { var s ServerFirewallStatus; request("server-firewall", nil, &s); return s }
	start := func() {
		t.Helper()
		exe, _ := os.Executable()
		child = exec.Command(exe, "-test.run=^TestServerFirewallHelperProcess$")
		child.Env = append(os.Environ(), "OMNILINK_FIREWALL_HELPER_CHILD="+path)
		log.Reset()
		child.Stdout = &log
		child.Stderr = &log
		if e := child.Start(); e != nil {
			t.Fatal(e)
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			code, _, e := Forward(context.Background(), c.Socket, "GET", "server-firewall", nil)
			if e == nil && code == 200 {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		stop(true)
		t.Fatalf("helper startup failed: %s", log.String())
	}
	trial := func(p ServerFirewallPolicy) ServerFirewallStatus {
		var plan ServerFirewallPlan
		request("server-firewall/plan", ServerFirewallDraft{Revision: status().Revision, Policy: p}, &plan)
		var s ServerFirewallStatus
		request("server-firewall/apply", plan, &s)
		if s.Pending == nil {
			t.Fatal("missing pending trial")
		}
		return s
	}
	start()
	var network struct{ Capabilities []Capability }
	request("status", nil, &network)
	for _, v := range network.Capabilities {
		if v.Kind == Firewall && v.Available {
			t.Fatal("host firewall silently enabled kernel guard")
		}
	}
	p := defaultServerFirewall()
	p.Enabled = true
	s := trial(p)
	request("server-firewall/confirm", map[string]string{"token": s.Pending.Next.Token}, nil)
	disabled := p
	disabled.Enabled = false
	trial(disabled)
	stop(true)
	start()
	if s = status(); s.Pending != nil || !s.Policy.Enabled || s.Error != "" {
		t.Fatalf("crash recovery: %+v", s)
	}
	trial(disabled)
	stop(false)
	start()
	if s = status(); s.Pending != nil || !s.Policy.Enabled || s.Error != "" {
		t.Fatalf("shutdown recovery: %+v", s)
	}
	stop(false)
	if b, e := exec.Command("nft", "delete", "table", "inet", serverFirewallTable).CombinedOutput(); e != nil {
		t.Fatalf("simulate boot: %v %s", e, b)
	}
	start()
	if s = status(); !s.Policy.Enabled || s.Error != "" {
		t.Fatalf("boot recovery: %+v", s)
	}
	trial(disabled)
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		s = status()
		if s.Pending == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if s.Pending != nil || !s.Policy.Enabled || s.Error != "" {
		t.Fatalf("watchdog recovery: %+v", s)
	}
	stop(false)
}
