//go:build linux

package app

import (
	"os"
	"os/exec"
	"stunturn/internal/model"
	"testing"
	"time"
)

// Run only in a disposable root network namespace. No host firewall or routes
// are changed: removing this fixture's address interrupts real ICE sockets,
// while loopback HTTPS and the control plane remain available.
func TestPublishedAutoRecoversFromUnderlayAddressLoss(t *testing.T) {
	if os.Getenv("OMNILINK_UNDERLAY_KERNEL_TEST") != "1" {
		t.Skip("isolated root underlay acceptance")
	}
	self, _ := os.Readlink("/proc/self/ns/net")
	host, _ := os.Readlink("/proc/1/ns/net")
	if self == "" || self == host {
		t.Fatal("private network namespace required")
	}
	command := func(args ...string) {
		t.Helper()
		if out, e := exec.Command("ip", args...).CombinedOutput(); e != nil {
			t.Fatalf("ip %v: %v %s", args, e, out)
		}
	}
	command("link", "set", "lo", "up")
	command("link", "add", "qa-ice", "type", "dummy")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "qa-ice").Run() })
	command("link", "set", "qa-ice", "up")
	command("address", "add", "192.0.2.10/32", "dev", "qa-ice")
	f := newPathFaultFixture(t, true)
	proxy, packet := f.bind(t, "auto", false), f.bind(t, "auto", true)
	f.ready(t, proxy, packet)
	for _, b := range []model.AccessBinding{proxy, packet} {
		_, s := f.status(b)
		if s.Path == nil || s.Path.Kind != "direct" {
			t.Fatalf("not a direct ICE baseline: %+v", s.Path)
		}
	}
	c := accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	accessTestEcho(t, c, "before-address-loss")
	c.Close()
	faultPacketEcho(t, f.ctx, packet, "packet-before-loss")
	before := model.Digest(f.gateway.store.snapshot().Resources)
	command("address", "del", "192.0.2.10/32", "dev", "qa-ice")
	faultEventually(t, 65*time.Second, func() bool {
		for _, b := range []model.AccessBinding{proxy, packet} {
			d, s := f.status(b)
			if d.Code != "ready" || s.Path == nil || s.Path.Carrier != "HTTPS" {
				return false
			}
		}
		return true
	})
	c = accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	accessTestEcho(t, c, "after-address-loss")
	c.Close()
	faultPacketEcho(t, f.ctx, packet, "packet-after-loss")
	command("address", "add", "192.0.2.10/32", "dev", "qa-ice")
	// A recovered underlay must not disrupt the working fallback connection.
	c = accessTestProxy(t, proxy.Access.Listen, "8.8.8.8:443")
	accessTestEcho(t, c, "after-address-restore")
	c.Close()
	if model.Digest(f.gateway.store.snapshot().Resources) != before {
		t.Fatal("path recovery rewrote authority")
	}
}
