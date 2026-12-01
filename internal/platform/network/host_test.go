package network

import (
	"encoding/json"
	"strings"
	"testing"
)

func testHost() HostSpec {
	return HostSpec{Name: "ol-lan", Kind: "vlan", Parent: "eth0", VLAN: 42, MTU: 1500, Addresses: []string{"192.0.2.1/24", "fd42:42::1/64"}, Zone: HostZone{Input: "drop", Output: "accept", Forward: "drop"}}
}
func TestHostValidationAndIsolation(t *testing.T) {
	base := testHost()
	if e := ValidateHost(base); e != nil {
		t.Fatal(e)
	}
	cases := map[string]func(*HostSpec){"physical takeover": func(s *HostSpec) { s.Name = "eth0" }, "shell parent": func(s *HostSpec) { s.Parent = "eth0;id" }, "VLAN zero": func(s *HostSpec) { s.VLAN = 0 }, "network address": func(s *HostSpec) { s.Addresses = []string{"192.0.2.0/24"} }, "overlap": func(s *HostSpec) { s.Addresses = append(s.Addresses, "192.0.2.2/24") }, "wrong family": func(s *HostSpec) {
		s.Zone.Rules = []HostRule{{Direction: "input", Family: "ipv6", Protocol: "tcp", Action: "accept", Source: "192.0.2.0/24"}}
	}, "zero port": func(s *HostSpec) {
		s.Zone.Rules = []HostRule{{Direction: "input", Family: "ipv4", Protocol: "tcp", Action: "accept", Ports: []uint16{0}}}
	}, "broad NAT": func(s *HostSpec) { s.NAT = []HostNAT{{Kind: "masquerade", Source: "0.0.0.0/0", Egress: "wan0"}} }, "foreign DHCP": func(s *HostSpec) { s.DHCP = &HostDHCP{Start: "198.51.100.2", End: "198.51.100.20", LeaseSeconds: 3600} }, "DHCP server IP": func(s *HostSpec) { s.DHCP = &HostDHCP{Start: "192.0.2.1", End: "192.0.2.20", LeaseSeconds: 3600} }, "DHCP broadcast": func(s *HostSpec) { s.DHCP = &HostDHCP{Start: "192.0.2.2", End: "192.0.2.255", LeaseSeconds: 3600} }}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			b, _ := json.Marshal(base)
			var s HostSpec
			json.Unmarshal(b, &s)
			change(&s)
			if ValidateHost(s) == nil {
				t.Fatal("unsafe host spec accepted")
			}
		})
	}
	s := testHost()
	s.DHCP = &HostDHCP{Start: "192.0.2.20", End: "192.0.2.100", LeaseSeconds: 3600, Router: "192.0.2.1", DNS: []string{"192.0.2.2"}, Reservations: []HostReservation{{MAC: "02:00:00:00:00:03", Address: "192.0.2.3"}}}
	if e := ValidateHost(s); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(s)
	r := Request{Owner: Owner{Network: "local-system", Node: "local", Binding: "lan"}, Revision: "one", Resources: []Resource{{Kind: HostNetwork, ID: "lan", Spec: b}}}
	if e := ValidateHostRequest(r); e != nil {
		t.Fatal(e)
	}
	r.Owner.Network = "mesh"
	if ValidateHostRequest(r) == nil {
		t.Fatal("host config confused with network grant")
	}
}
func TestHostIPTablesStrictRoundTrip(t *testing.T) {
	text := "iptables -A INPUT -i ol-lan -s 192.0.2.0/24 -p tcp --dport 443 -j ACCEPT\nip6tables -A FORWARD -o ol-lan -p ipv6-icmp -j DROP\n"
	rules, e := ImportIPTables(text, "ol-lan")
	if e != nil || len(rules) != 2 {
		t.Fatalf("%v %v", rules, e)
	}
	if rules[1].Scope != "egress" {
		t.Fatal("lost egress scope")
	}
	out, e := ExportIPTables("ol-lan", rules)
	if e != nil {
		t.Fatal(e)
	}
	again, e := ImportIPTables(out, "ol-lan")
	a, _ := json.Marshal(rules)
	b, _ := json.Marshal(again)
	if e != nil || string(a) != string(b) {
		t.Fatalf("%s %s %v", a, b, e)
	}
	for _, bad := range []string{"iptables -F", "iptables -P INPUT ACCEPT", "iptables -A INPUT -i eth0 -j ACCEPT", "iptables -A INPUT -i ol-lan -m conntrack --ctstate ESTABLISHED -j ACCEPT", "iptables -A INPUT -i ol-lan -j ACCEPT; id", "iptables -A INPUT -o ol-lan -j ACCEPT", "iptables -A INPUT -i ol-lan -p tcp --dport 1:65535 -j ACCEPT", strings.Repeat("x", 32769)} {
		if _, e := ImportIPTables(bad, "ol-lan"); e == nil {
			t.Fatalf("unsupported syntax accepted: %s", bad)
		}
	}
}
