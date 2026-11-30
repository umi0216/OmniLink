package routing

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"stunturn/internal/model"
)

func name(t *testing.T, v string) dnsmessage.Name {
	t.Helper()
	n, e := dnsmessage.NewName(v)
	if e != nil {
		t.Fatal(e)
	}
	return n
}
func address(t *testing.T, owner, ip string, ttl uint32) dnsmessage.Resource {
	t.Helper()
	a := netip.MustParseAddr(ip)
	r := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name(t, owner), TTL: ttl, Class: dnsmessage.ClassINET}}
	if a.Is4() {
		r.Header.Type = dnsmessage.TypeA
		r.Body = &dnsmessage.AResource{A: a.As4()}
	} else {
		r.Header.Type = dnsmessage.TypeAAAA
		r.Body = &dnsmessage.AAAAResource{AAAA: a.As16()}
	}
	return r
}
func alias(t *testing.T, owner, target string, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name(t, owner), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.CNAMEResource{CNAME: name(t, target)}}
}
func dnsFixture(t *testing.T) (dnsmessage.Question, dnsmessage.Message) {
	q := dnsmessage.Question{Name: name(t, "App.Example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	r := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{alias(t, "app.example.", "cdn.example.", 30), address(t, "cdn.example.", "203.0.113.10", 60)}}
	return q, r
}

func TestRoutingOnlyLearnsCorrelatedCNAMEAddresses(t *testing.T) {
	q, r := dnsFixture(t)
	r.Answers = append(r.Answers, address(t, "unrelated.example.", "203.0.113.99", 10), address(t, "cdn.example.", "2001:db8::10", 10))
	r.Additionals = []dnsmessage.Resource{address(t, "app.example.", "203.0.113.90", 10)}
	now := time.Now()
	got, err := DNSAddresses(q, r, now)
	if err != nil || got.Name != "app.example" || len(got.Addresses) != 1 || got.Addresses[0].Address.String() != "203.0.113.10" || !got.Addresses[0].Until.Equal(now.Add(30*time.Second)) {
		t.Fatal(got, err)
	}
	q.Type = dnsmessage.TypeAAAA
	r.Questions[0].Type = q.Type
	got, err = DNSAddresses(q, r, now)
	if err != nil || len(got.Addresses) != 1 || got.Addresses[0].Address.String() != "2001:db8::10" {
		t.Fatal(got, err)
	}
}
func TestRoutingRejectsAmbiguousOrIncompleteDNS(t *testing.T) {
	for name, change := range map[string]func(*dnsmessage.Question, *dnsmessage.Message){
		"other question":  func(q *dnsmessage.Question, r *dnsmessage.Message) { r.Questions[0].Name = name(t, "other.example.") },
		"different class": func(q *dnsmessage.Question, r *dnsmessage.Message) { r.Questions[0].Class = dnsmessage.ClassCHAOS },
		"truncated":       func(q *dnsmessage.Question, r *dnsmessage.Message) { r.Truncated = true },
		"loop": func(q *dnsmessage.Question, r *dnsmessage.Message) {
			r.Answers = []dnsmessage.Resource{alias(t, "app.example.", "cdn.example.", 30), alias(t, "cdn.example.", "app.example.", 30)}
		},
		"two CNAMEs": func(q *dnsmessage.Question, r *dnsmessage.Message) {
			r.Answers = append(r.Answers, alias(t, "app.example.", "other.example.", 30))
		},
		"CNAME and address": func(q *dnsmessage.Question, r *dnsmessage.Message) {
			r.Answers = append(r.Answers, address(t, "app.example.", "203.0.113.11", 10))
		},
		"zero TTL": func(q *dnsmessage.Question, r *dnsmessage.Message) { r.Answers[0].Header.TTL = 0 },
		"mapped IPv6": func(q *dnsmessage.Question, r *dnsmessage.Message) {
			q.Type = dnsmessage.TypeAAAA
			r.Questions[0].Type = q.Type
			r.Answers = []dnsmessage.Resource{address(t, "app.example.", "::ffff:192.0.2.1", 30)}
		},
		"too many records": func(q *dnsmessage.Question, r *dnsmessage.Message) {
			for len(r.Answers) <= 256 {
				r.Answers = append(r.Answers, r.Answers[1])
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			q, r := dnsFixture(t)
			change(&q, &r)
			if got, err := DNSAddresses(q, r, time.Now()); err == nil {
				t.Fatal("unsafe route observation", got)
			}
		})
	}
}
func TestRoutingTTLAndNegativeAnswers(t *testing.T) {
	q, r := dnsFixture(t)
	r.Answers = []dnsmessage.Resource{address(t, "app.example.", "203.0.113.10", 3600), address(t, "app.example.", "203.0.113.10", 400)}
	now := time.Now()
	got, err := DNSAddresses(q, r, now)
	if err != nil || len(got.Addresses) != 1 || !got.Addresses[0].Until.Equal(now.Add(MaxDNSTTL)) {
		t.Fatal(got, err)
	}
	r.RCode = dnsmessage.RCodeNameError
	got, err = DNSAddresses(q, r, now)
	if err != nil || len(got.Addresses) != 0 {
		t.Fatal(got, err)
	}
}
func TestDomainSelectorsUseLabelBoundariesAndExactBindings(t *testing.T) {
	a := model.ResourceRef{Network: "n", ID: "a", Revision: "1"}
	b := model.ResourceRef{Network: "n", ID: "b", Revision: "1"}
	rules := []DomainSelector{{Pattern: "*.example.com", Binding: a}, {Pattern: "example.com", Binding: b}}
	if err := ValidateDomainSelectors("n", rules); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		want  model.ResourceRef
		found bool
	}{{"A.Example.com.", a, true}, {"x.y.example.com", a, true}, {"example.com", b, true}, {"notexample.com", model.ResourceRef{}, false}, {"example.com.attacker.test", model.ResourceRef{}, false}} {
		got, found, err := MatchDomain(rules, c.name)
		if err != nil || found != c.found || got != c.want {
			t.Fatal(c, got, found, err)
		}
	}
	for _, bad := range [][]DomainSelector{{{Pattern: "*.example.com", Binding: a}, {Pattern: "*.sub.example.com", Binding: b}}, {{Pattern: "EXAMPLE.com", Binding: a}}, {{Pattern: "example.com.", Binding: a}}, {{Pattern: "a.*.example.com", Binding: a}}, {{Pattern: "example.com", Binding: model.ResourceRef{Network: "other", ID: "a", Revision: "1"}}}} {
		if ValidateDomainSelectors("n", bad) == nil {
			t.Fatal("ambiguous selectors", bad)
		}
	}
}
