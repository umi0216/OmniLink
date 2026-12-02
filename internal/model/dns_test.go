package model

import "testing"

func TestDNSAccessValidation(t *testing.T) {
	for _, d := range []DNSAccess{{Upstream: "8.8.8.8:853", ServerName: "resolver.example"}, {Upstream: "[2001:4860:4860::8888]:853"}} {
		if err := ValidateDNSAccess("tls", &d); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []DNSAccess{{Upstream: "resolver.example:853"}, {Upstream: "8.8.8.8:0"}, {Upstream: "[::ffff:8.8.8.8]:853"}, {Upstream: "[fe80::1%eth0]:853"}, {Upstream: "8.8.8.8:853", ServerName: "*.example"}, {Upstream: "8.8.8.8:853", ServerName: "resolver.example."}, {Upstream: "8.8.8.8:853", ServerName: "localhost\n"}} {
		if ValidateDNSAccess("tls", &d) == nil {
			t.Fatal("unsafe upstream", d)
		}
	}
	if ValidateDNSAccess("tcp", &DNSAccess{Upstream: "8.8.8.8:53", ServerName: "resolver.example"}) == nil {
		t.Fatal("TLS identity silently ignored")
	}
}
func TestDNSOwnsBothLoopbackListenerFamilies(t *testing.T) {
	d := AccessSpec{Mode: "dns", Listen: "127.0.0.1:1053"}
	p := AccessSpec{Mode: "proxy", Listen: "[::1]:1053"}
	if !AccessListenersOverlap(d, p) || !AccessListenersOverlap(p, d) {
		t.Fatal("dual stack collision ignored")
	}
	d.Mode = "proxy"
	if AccessListenersOverlap(d, p) {
		t.Fatal("independent proxy families collide")
	}
	d.Mode = "dns"
	p.Listen = "[::1]:1054"
	if AccessListenersOverlap(d, p) {
		t.Fatal("different ports collide")
	}
}

func TestUDPPortListenerDoesNotReserveTCP(t *testing.T) {
	udp := AccessSpec{Mode: "port", Protocol: "udp", Listen: "127.0.0.1:18080"}
	tcp := AccessSpec{Mode: "port", Protocol: "tcp", Listen: udp.Listen}
	if AccessListenersOverlap(udp, tcp) || AccessListenersOverlap(tcp, udp) {
		t.Fatal("UDP reserved TCP")
	}
	dns := AccessSpec{Mode: "dns", Listen: "[::1]:18080"}
	if !AccessListenersOverlap(udp, dns) || !AccessListenersOverlap(dns, udp) {
		t.Fatal("DNS UDP conflict missed")
	}
	socks := AccessSpec{Mode: "proxy", Protocol: "socks5-udp", Listen: udp.Listen}
	if AccessListenersOverlap(udp, socks) || !AccessListenersOverlap(tcp, socks) {
		t.Fatal("SOCKS UDP control listener is TCP")
	}
}
