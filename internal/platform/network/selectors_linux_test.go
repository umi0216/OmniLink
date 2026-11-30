//go:build linux

package network

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"stunturn/internal/platform/tun"
	"stunturn/internal/transport/packet"
)

func TestTrafficSelectorsNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_SELECTORS_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-n", "true").Run(); err != nil {
			t.Skip("requires root-owned isolated namespace for multiple kernel UIDs")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-n", exe, "-test.run=^TestTrafficSelectorsNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_SELECTORS_NAMESPACE=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		t.Log(string(output))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ip, _ := exec.LookPath("ip")
	l := &Linux{uid: 165535, ip: ip}
	r := dualStackRequest(t)
	uid := uint32(0)
	for i := range r.Resources {
		if r.Resources[i].Kind != Rule {
			continue
		}
		s, _ := spec[RuleSpec](r.Resources[i])
		if s.BypassService {
			continue
		}
		s.UID = &uid
		s.Source = "198.18.99.2/32"
		if ruleFamily(s) == "ipv6" {
			s.Source = "fd42:40::2/128"
		}
		r.Resources[i] = resourceSpec(t, Rule, r.Resources[i].ID, s)
	}
	m, err := Open(filepath.Join(t.TempDir(), "ledger"), l, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	status := txnApply(t, m, txnPlan(t, m, r))
	if _, err = m.Confirm(ctx, r.Owner, status.Transaction); err != nil {
		t.Fatal(err)
	}
	dev, err := tun.Open("ol-check")
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	received := make(chan []byte, 8)
	go func() {
		for {
			b, e := dev.ReadPacket()
			if e != nil {
				return
			}
			select {
			case received <- b:
			case <-ctx.Done():
				return
			}
		}
	}()
	for _, v := range [][3]string{{"-4", "198.18.99.2", "198.19.0.1"}, {"-6", "fd42:40::2", "fd42:41::1"}} {
		got, err := l.run(ctx, v[0], "-j", "route", "get", v[2], "from", v[1], "uid", "0")
		if err != nil {
			t.Fatal(string(got), err)
		}
		var rows []map[string]any
		json.Unmarshal(got, &rows)
		if len(rows) != 1 || rows[0]["dev"] != "ol-check" {
			t.Fatal("selected route missing", string(got))
		}
		for _, u := range []string{"1001", "165535"} {
			if got, err = l.run(ctx, v[0], "-j", "route", "get", v[2], "from", v[1], "uid", u); err == nil {
				t.Fatal("unselected or service UID captured", u, string(got))
			}
		}
		conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(v[1])}, &net.UDPAddr{IP: net.ParseIP(v[2]), Port: 8080})
		if err != nil {
			t.Fatal(err)
		}
		_, err = conn.Write([]byte("selected-process-packet"))
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		select {
		case raw := <-received:
			f, ok := packet.ParseNative(raw)
			if !ok || f.Source.String() != v[1] || f.Destination.String() != v[2] || f.Network != "udp" {
				t.Fatal("wrong selected packet", f)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("selected socket bypassed TUN")
		}
	}
	// Editing a selector changes resource identity, even when priority/table match.
	var original RuleSpec
	for _, res := range r.Resources {
		if res.ID == "policy6" {
			original, _ = spec[RuleSpec](res)
		}
	}
	if _, err = l.run(ctx, l.ruleArgs("del", original)...); err != nil {
		t.Fatal(err)
	}
	foreign := original
	other := uint32(1001)
	foreign.UID = &other
	if _, err = l.run(ctx, l.ruleArgs("add", foreign)...); err != nil {
		t.Fatal(err)
	}
	dev.Close()
	if _, err = m.Recover(ctx, r.Owner, status.Transaction); err == nil {
		t.Fatal("foreign UID policy removed")
	}
	if _, err = l.run(ctx, l.ruleArgs("del", foreign)...); err != nil {
		t.Fatal(err)
	}
	if _, err = l.run(ctx, l.ruleArgs("add", original)...); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Recover(ctx, r.Owner, status.Transaction); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficSelectorsRejectUnsafeIntent(t *testing.T) {
	l := &Linux{uid: 1234}
	r := dualStackRequest(t)
	for _, s := range []RuleSpec{
		{Table: 20300, Priority: 20300, Destination: "198.19.0.0/24", Source: "fd42::/64"},
		{Table: 20300, Priority: 20300, Destination: "198.19.0.0/24", Source: "0.0.0.0/0"},
		{Table: 20300, Priority: 20300, Destination: "198.19.0.0/24", UID: func() *uint32 { v := uint32(1234); return &v }()},
	} {
		r.Resources[3] = resourceSpec(t, Rule, "policy", s)
		if l.Validate(r) == nil {
			t.Fatal("unsafe selector accepted", s)
		}
	}
}
