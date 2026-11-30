package access

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"stunturn/internal/model"
)

func dnsQuery(t *testing.T) []byte {
	t.Helper()
	name, _ := dnsmessage.NewName("example.test.")
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1234, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func dnsMockAnswer(c net.Conn, change func(*dnsmessage.Message)) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return
	}
	b := make([]byte, int(binary.BigEndian.Uint16(size[:])))
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	var r dnsmessage.Message
	if r.Unpack(b) != nil {
		return
	}
	r.Response = true
	r.AuthenticData = true
	r.RecursionAvailable = true
	r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: r.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 80}}}}
	if change != nil {
		change(&r)
	}
	b, _ = r.Pack()
	binary.BigEndian.PutUint16(size[:], uint16(len(b)))
	c.Write(append(size[:], b...))
}
func dnsMockClient(t *testing.T, change func(*dnsmessage.Message)) *DNSClient {
	t.Helper()
	return &DNSClient{Protocol: "tcp", Config: model.DNSAccess{Upstream: "192.0.2.53:53"}, Dial: func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != "192.0.2.53:53" {
			t.Errorf("wrong authorized target %s %s", network, target)
		}
		a, b := net.Pipe()
		go dnsMockAnswer(b, change)
		return a, nil
	}}
}

func TestDNSConfiguredRoutingRequiresObserverBeforeDial(t *testing.T) {
	d := dnsMockClient(t, nil)
	d.Config.Routes = []model.DomainSelector{{Pattern: "example.test", Binding: model.ResourceRef{Network: "network", ID: "exit", Revision: "revision"}}}
	d.Dial = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("missing routing observer reached upstream")
		return nil, errors.New("unexpected dial")
	}
	if _, err := d.Exchange(context.Background(), dnsQuery(t)); err == nil {
		t.Fatal("configured routing silently bypassed")
	}
}

func TestDNSAuthorizedStreamAndCorrelation(t *testing.T) {
	q := dnsQuery(t)
	observed := false
	d := dnsMockClient(t, nil)
	d.Observe = func(_ context.Context, q dnsmessage.Question, r *dnsmessage.Message) error {
		observed = true
		if q.Name.String() != "example.test." || len(r.Answers) != 1 {
			t.Fatal("wrong observation")
		}
		return nil
	}
	b, err := d.Exchange(context.Background(), q)
	var r dnsmessage.Message
	if err != nil || r.Unpack(b) != nil || len(r.Answers) != 1 || r.AuthenticData || !observed {
		t.Fatal("DNS exchange", r, err)
	}
	for name, change := range map[string]func(*dnsmessage.Message){
		"id": func(r *dnsmessage.Message) { r.ID++ }, "question": func(r *dnsmessage.Message) { r.Questions[0].Name, _ = dnsmessage.NewName("other.test.") },
		"type": func(r *dnsmessage.Message) { r.Questions[0].Type = dnsmessage.TypeAAAA }, "not reply": func(r *dnsmessage.Message) { r.Response = false },
	} {
		t.Run(name, func(t *testing.T) {
			d := dnsMockClient(t, change)
			d.Observe = func(context.Context, dnsmessage.Question, *dnsmessage.Message) error {
				t.Error("uncorrelated answer observed")
				return nil
			}
			if _, err := d.Exchange(context.Background(), q); err == nil {
				t.Fatal("uncorrelated reply accepted")
			}
		})
	}
	d = dnsMockClient(t, nil)
	d.Observe = func(context.Context, dnsmessage.Question, *dnsmessage.Message) error {
		return errors.New("route admission failed")
	}
	if _, err = d.Exchange(context.Background(), q); err == nil {
		t.Fatal("DNS answer published before route admission")
	}
	d.Dial = nil
	if _, err = d.Exchange(context.Background(), q); err == nil {
		t.Fatal("physical fallback")
	}
}
func TestDNSUpstreamTLSNeverFallsBack(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	leaf := certServer.Certificate()
	certServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, good := range []bool{true, false} {
		var calls atomic.Int32
		d := &DNSClient{Protocol: "tls", Config: model.DNSAccess{Upstream: "127.0.0.1:853", ServerName: "example.com"}, Roots: roots, Dial: func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			a, b := net.Pipe()
			go dnsMockAnswer(tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), nil)
			return a, nil
		}}
		if !good {
			d.Config.ServerName = "wrong.test"
		}
		_, err := d.Exchange(context.Background(), dnsQuery(t))
		if (err == nil) != good || calls.Load() != 1 {
			t.Fatal("TLS authentication/fallback", good, calls.Load(), err)
		}
	}
}
func TestDNSCancellationAndFailureResponse(t *testing.T) {
	d := dnsMockClient(t, nil)
	d.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("revoked") }
	var r dnsmessage.Message
	if r.Unpack(d.reply(context.Background(), dnsQuery(t))) != nil || r.RCode != dnsmessage.RCodeServerFailure || len(r.Answers) != 0 {
		t.Fatal("revocation did not fail closed")
	}
	peer := make(chan net.Conn, 1)
	d.Dial = func(context.Context, string, string) (net.Conn, error) { a, b := net.Pipe(); peer <- b; return a, nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := d.Exchange(ctx, dnsQuery(t)); done <- err }()
	b := <-peer
	defer b.Close()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled DNS succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("DNS did not cancel")
	}
}
func TestDNSLocalUDPAndTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := dnsMockClient(t, func(r *dnsmessage.Message) {
		r.Answers = nil
		for i := 0; i < 100; i++ {
			r.Answers = append(r.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: r.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.TXTResource{TXT: []string{strings.Repeat("a", 32)}}})
		}
	})
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	udpDone := make(chan error, 1)
	go func() { udpDone <- d.ServeUDP(ctx, u) }()
	c, err := net.Dial("udp", u.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(dnsQuery(t))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	var r dnsmessage.Message
	if err != nil || r.Unpack(buf[:n]) != nil || !r.Truncated || len(r.Answers) != 0 || n > 512 {
		t.Fatal("UDP truncation", n, r, err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tcpDone := make(chan struct{})
	go func() { defer close(tcpDone); d.HandleTCP(ctx, b) }()
	a.SetDeadline(time.Now().Add(2 * time.Second))
	q := dnsQuery(t)
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(q)))
	a.Write(append(size[:], q...))
	if _, err = io.ReadFull(a, size[:]); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err = io.ReadFull(a, data); err != nil || r.Unpack(data) != nil || r.Truncated || len(r.Answers) != 100 {
		t.Fatal("TCP full answer", err)
	}
	cancel()
	select {
	case <-udpDone:
	case <-time.After(time.Second):
		t.Fatal("UDP worker did not stop")
	}
	select {
	case <-tcpDone:
	case <-time.After(time.Second):
		t.Fatal("TCP worker did not stop")
	}
}
