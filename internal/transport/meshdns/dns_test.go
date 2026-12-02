package meshdns

import (
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"testing"
)

func TestDNSAuthorityAndFamilies(t *testing.T) {
	lookup := func(name string) []netip.Addr {
		if name == "node.mesh." {
			return []netip.Addr{netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("fd42::1")}
		}
		return nil
	}
	for _, tt := range []struct {
		name  string
		kind  dnsmessage.Type
		count int
		code  dnsmessage.RCode
	}{{"node.mesh.", dnsmessage.TypeA, 1, 0}, {"node.mesh.", dnsmessage.TypeAAAA, 1, 0}, {"foreign.mesh.", dnsmessage.TypeA, 0, dnsmessage.RCodeNameError}, {"example.org.", dnsmessage.TypeA, 0, dnsmessage.RCodeRefused}} {
		name, _ := dnsmessage.NewName(tt.name)
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{{Name: name, Type: tt.kind, Class: dnsmessage.ClassINET}}}
		b, _ := query.Pack()
		var reply dnsmessage.Message
		if e := reply.Unpack(DNSReply(b, lookup)); e != nil || reply.ID != 42 || reply.RCode != tt.code || len(reply.Answers) != tt.count {
			t.Fatal(tt, reply, e)
		}
	}
	if DNSReply([]byte{1, 2, 3}, lookup) != nil {
		t.Fatal("invalid query")
	}
}
