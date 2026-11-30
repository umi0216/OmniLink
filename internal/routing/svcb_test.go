package routing

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func svc(t *testing.T, owner, target string, priority uint16, ttl uint32, params ...[]byte) dnsmessage.Resource {
	t.Helper()
	b := dnsmessage.SVCBResource{Priority: priority, Target: name(t, target)}
	for _, p := range params {
		b.Params = append(b.Params, dnsmessage.SVCParam{Key: dnsmessage.SVCParamKey(binary.BigEndian.Uint16(p)), Value: p[4:]})
	}
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name(t, owner), Type: 65, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.HTTPSResource{SVCBResource: b}}
}
func parameter(key uint16, value []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, key)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
	return append(b, value...)
}
func TestHTTPSRoutingHintsAliasesAndAdditionalEndpoints(t *testing.T) {
	q := dnsmessage.Question{Name: name(t, "app.example."), Type: 65, Class: dnsmessage.ClassINET}
	r := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{
		svc(t, "app.example.", "svc.example.", 0, 40),
		svc(t, "svc.example.", "endpoint.example.", 1, 60, parameter(4, netip.MustParseAddr("203.0.113.1").AsSlice()), parameter(6, netip.MustParseAddr("2001:db8::1").AsSlice())),
	}, Additionals: []dnsmessage.Resource{address(t, "endpoint.example.", "203.0.113.2", 20), address(t, "unrelated.example.", "203.0.113.99", 20)}}
	// Exercise actual library packing/unpacking of typed SVCB records.
	b, err := r.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Unpack(b); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	got, err := DNSAddresses(q, r, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Addresses) != 3 || len(got.Related) != 2 {
		t.Fatal(got)
	}
	for _, a := range got.Addresses {
		ttl := 40 * time.Second
		if a.Address.String() == "203.0.113.2" {
			ttl = 20 * time.Second
		}
		if !a.Until.Equal(now.Add(ttl)) {
			t.Fatal("TTL exceeds related chain", a)
		}
	}
	if got.Related[0].Name != "endpoint.example" || got.Related[1].Name != "svc.example" {
		t.Fatal(got.Related)
	}
}
func TestHTTPSRoutingRejectsAmbiguousHints(t *testing.T) {
	for label, rr := range map[string]dnsmessage.Resource{
		"empty hint":     svc(t, "app.example.", ".", 1, 30, parameter(4, nil)),
		"truncated ipv4": svc(t, "app.example.", ".", 1, 30, parameter(4, []byte{1, 2, 3})),
		"mapped ipv6":    svc(t, "app.example.", ".", 1, 30, parameter(6, netip.MustParseAddr("::ffff:192.0.2.1").AsSlice())),
		"unordered keys": svc(t, "app.example.", ".", 1, 30, parameter(6, netip.MustParseAddr("2001:db8::1").AsSlice()), parameter(4, []byte{1, 1, 1, 1})),
		"duplicate keys": svc(t, "app.example.", ".", 1, 30, parameter(4, []byte{1, 1, 1, 1}), parameter(4, []byte{1, 0, 0, 1})),
		"zero ttl":       svc(t, "app.example.", ".", 1, 0, parameter(4, []byte{1, 1, 1, 1})),
	} {
		t.Run(label, func(t *testing.T) {
			q := dnsmessage.Question{Name: name(t, "app.example."), Type: 65, Class: dnsmessage.ClassINET}
			r := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{rr}}
			if _, err := DNSAddresses(q, r, time.Now()); err == nil {
				t.Fatal("unsafe service route")
			}
		})
	}
	rr := svc(t, "app.example.", ".", 1, 30)
	rr.Body = &dnsmessage.UnknownResource{Type: 65, Data: []byte{0, 1, 0xc0, 12}}
	if _, err := parseServiceRecord(rr); err == nil {
		t.Fatal("unparsed resource body accepted")
	}
}
func TestHTTPSAliasModeIgnoresServiceHintsWithoutDroppingRecord(t *testing.T) {
	q := dnsmessage.Question{Name: name(t, "app.example."), Type: 65, Class: dnsmessage.ClassINET}
	r := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}, Answers: []dnsmessage.Resource{
		svc(t, "app.example.", "next.example.", 0, 30, parameter(4, []byte{1})),
		svc(t, "app.example.", ".", 1, 30, parameter(4, []byte{1, 1, 1, 1})),
	}}
	before, _ := r.Pack()
	got, err := DNSAddresses(q, r, time.Now())
	if err != nil || len(got.Addresses) != 0 || len(got.Related) != 1 {
		t.Fatal(got, err)
	}
	after, _ := r.Pack()
	if string(before) != string(after) {
		t.Fatal("routing parser rewrote service semantics")
	}
}
