package routing

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"stunturn/internal/model"
)

func observerFixture(t *testing.T) (*Cache, model.ResourceRef, []DomainSelector) {
	c, err := OpenCache(filepath.Join(t.TempDir(), "aliases.json"))
	if err != nil {
		t.Fatal(err)
	}
	parent := model.ResourceRef{Network: "n", ID: "dns", Revision: "1"}
	rules := []DomainSelector{{Pattern: "app.example", Binding: model.ResourceRef{Network: "n", ID: "exit", Revision: "3"}}}
	return c, parent, rules
}
func TestDNSRoutingAdmissionPrecedesReplyAndAliasesSurviveRestart(t *testing.T) {
	c, parent, rules := observerFixture(t)
	now := time.Now()
	c.now = func() time.Time { return now }
	q, reply := dnsFixture(t)
	reply.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name(t, "."), Type: dnsmessage.TypeOPT, TTL: 32768, Class: 1232}, Body: &dnsmessage.OPTResource{}}}
	admitted := false
	err := c.Observe(context.Background(), parent, rules, q, &reply, func(_ context.Context, target model.ResourceRef, addresses []ResolvedAddress) error {
		if target != rules[0].Binding || len(addresses) != 1 || addresses[0].Address != netip.MustParseAddr("203.0.113.10") {
			t.Fatal(target, addresses)
		}
		if reply.Answers[1].Header.TTL != 60 {
			t.Fatal("reply modified before admission")
		}
		now = now.Add(5 * time.Second)
		admitted = true
		return nil
	})
	if err != nil || !admitted || reply.Answers[1].Header.TTL != 25 || reply.Additionals[0].Header.TTL != 32768 {
		t.Fatal(reply, err)
	}
	reloaded, err := OpenCache(c.path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.now = c.now
	q.Name = name(t, "cdn.example.")
	reply = dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{address(t, "cdn.example.", "203.0.113.11", 120)}}
	if err = reloaded.Observe(context.Background(), parent, rules, q, &reply, func(_ context.Context, target model.ResourceRef, a []ResolvedAddress) error {
		if target != rules[0].Binding || !a[0].Until.Equal(now.Add(25*time.Second)) {
			t.Fatal("alias escaped original lifetime", target, a)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if reply.Answers[0].Header.TTL != 25 {
		t.Fatal("alias TTL extended")
	}
	called := false
	parent.Revision = "2"
	if err = reloaded.Observe(context.Background(), parent, rules, q, &reply, func(context.Context, model.ResourceRef, []ResolvedAddress) error { called = true; return nil }); err != nil || called {
		t.Fatal("old intent alias reused", err)
	}
}
func TestDNSRoutingFailuresCannotPublishOrPersistAliases(t *testing.T) {
	for _, mode := range []string{"admission", "storage", "expired", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			c, parent, rules := observerFixture(t)
			now := time.Now()
			c.now = func() time.Time { return now }
			q, reply := dnsFixture(t)
			before, _ := reply.Pack()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if mode == "storage" {
				c.save = func(string, any) error { return errors.New("disk unavailable") }
			}
			err := c.Observe(ctx, parent, rules, q, &reply, func(context.Context, model.ResourceRef, []ResolvedAddress) error {
				if mode == "admission" {
					return errors.New("revoked")
				}
				if mode == "expired" {
					now = now.Add(time.Minute)
				}
				if mode == "canceled" {
					t.Fatal("canceled request admitted")
				}
				return nil
			})
			if err == nil {
				t.Fatal("failed routing admitted")
			}
			after, _ := reply.Pack()
			if string(before) != string(after) {
				t.Fatal("failed reply modified")
			}
			if len(c.disk.Entries) != 0 {
				t.Fatal("failed alias published")
			}
			if _, err = os.Stat(c.path); err == nil {
				t.Fatal("failed alias persisted")
			}
		})
	}
}
func TestDNSRoutingAliasCannotSelectAnotherConfiguredExit(t *testing.T) {
	c, parent, rules := observerFixture(t)
	rules = append(rules, DomainSelector{Pattern: "cdn.example", Binding: model.ResourceRef{Network: "n", ID: "other", Revision: "1"}})
	q, reply := dnsFixture(t)
	if err := c.Observe(context.Background(), parent, rules, q, &reply, func(context.Context, model.ResourceRef, []ResolvedAddress) error { return nil }); err == nil {
		t.Fatal("conflicting alias accepted")
	}
	if len(c.disk.Entries) != 0 {
		t.Fatal("conflicting alias persisted")
	}
}
