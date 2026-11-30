//go:build linux

package network

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func dependentCapture(t *testing.T, peer Request, status Status) Request {
	r := captureRequest(t)
	b, _ := json.Marshal(r)
	text := strings.NewReplacer("ol-check", "ol-default", "198.18.99.2", "198.18.99.4", "fd42:40::2", "fd42:40::4", "20300", "20400").Replace(string(b))
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatal(err)
	}
	r.Owner.Binding = "default"
	r.Capture.Peers = []CapturePeer{{Reference: TransactionRef{peer.Owner, status.Transaction}, Revision: peer.Revision, Interface: "ol-check", Sources: peer.Capture.Sources}}
	g, _ := DecodeGuard(r.Resources[1])
	g.Capture = r.Capture
	r.Resources[1] = resourceSpec(t, Firewall, "guard", g)
	for i := range r.Resources {
		r.Resources[i].ID = "default-" + r.Resources[i].ID
	}
	return r
}
func TestCaptureDependenciesRequireExactConfirmedSourceProtection(t *testing.T) {
	m, _, _ := txnFixture(t)
	ctx := context.Background()
	peer := sourceCaptureRequest(t)
	s := txnApply(t, m, txnPlan(t, m, peer))
	r := dependentCapture(t, peer, s)
	if _, err := m.Plan(ctx, r); err == nil {
		t.Fatal("unconfirmed peer adopted")
	}
	if _, err := m.Confirm(ctx, peer.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
	if err := (&Linux{uid: 165535, nft: "nft", capture: true}).Validate(r); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*CapturePeer){
		"token":     func(p *CapturePeer) { p.Reference.Transaction = strings.Repeat("a", 64) },
		"revision":  func(p *CapturePeer) { p.Revision = "stale" },
		"interface": func(p *CapturePeer) { p.Interface = "ol-foreign" },
		"source":    func(p *CapturePeer) { p.Sources = []string{"198.18.99.9/32"} },
		"network":   func(p *CapturePeer) { p.Reference.Owner.Network = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := dependentCapture(t, peer, s)
			change(&bad.Capture.Peers[0])
			if _, err := m.Plan(ctx, bad); err == nil {
				t.Fatal("unsafe capture dependency")
			}
		})
	}
	d := txnApply(t, m, txnPlan(t, m, r))
	if _, err := m.Confirm(ctx, r.Owner, d.Transaction); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Recover(ctx, peer.Owner, s.Transaction); err == nil {
		t.Fatal("referenced peer removed before borrower")
	}
	if _, err := m.Recover(ctx, r.Owner, d.Transaction); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Recover(ctx, peer.Owner, s.Transaction); err != nil {
		t.Fatal(err)
	}
}
