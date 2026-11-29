package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"stunturn/internal/access"
	"stunturn/internal/model"
)

type fixedExitResolver struct {
	ips   []netip.Addr
	calls int
}

func (r *fixedExitResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls++
	return r.ips, nil
}
func TestExitPolicyAndPinnedResolution(t *testing.T) {
	s := model.Service{Enabled: true, Kind: "exit", Name: "exit", Hosts: []string{"*.example.com", "8.8.8.8"}, Ports: []uint16{443}}
	if err := Validate(s); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"example.com:443", "badexample.com:443", "www.example.com:80", "user@www.example.com:443"} {
		if _, _, err := exitTarget(s, target); err == nil {
			t.Fatal("unauthorized", target)
		}
	}
	for _, raw := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.1.2.3", "100.64.1.1", "169.254.169.254", "fd00::1", "fe80::1", "224.0.0.1", "0.0.0.0", "192.0.2.1", "2001:db8::1", "64:ff9b::7f00:1"} {
		if publicExitIP(netip.MustParseAddr(raw)) {
			t.Fatal("unsafe IP", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicExitIP(netip.MustParseAddr(raw)) {
			t.Fatal("public IP rejected", raw)
		}
	}
	resolver := &fixedExitResolver{ips: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	calls := 0
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		calls++
		if address != "8.8.8.8:443" {
			t.Fatal("unvalidated DNS redial", address)
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	c, err := dialExitTarget(context.Background(), s, "WWW.EXAMPLE.COM.:443", resolver, dial)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if resolver.calls != 1 || calls != 1 {
		t.Fatal("resolution count")
	}
	resolver.ips = append(resolver.ips, netip.MustParseAddr("127.0.0.1"))
	if _, err = dialExitTarget(context.Background(), s, "www.example.com:443", resolver, dial); err == nil || calls != 1 {
		t.Fatal("mixed DNS addresses bypassed policy")
	}
}
func startProxyFixture(t *testing.T, protocol string, dial access.StreamDial) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); access.ServeProxy(ctx, c, protocol, dial) }()
		}
	}()
	return l.Addr().String()
}
func TestApplicationProxyHTTPAndCONNECT(t *testing.T) {
	var requests atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials leaked")
		}
		data, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%x", sha256.Sum256(data))
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	dial := func(ctx context.Context, address string) (net.Conn, error) {
		target := plain.Listener.Addr().String()
		if strings.HasSuffix(address, ":443") {
			target = secure.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", target)
	}
	addr := startProxyFixture(t, "http", dial)
	proxyURL, _ := url.Parse("http://" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), ProxyConnectHeader: http.Header{"Proxy-Authorization": []string{"connect-only"}}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	payload := bytes.Repeat([]byte("payload"), 40000)
	for _, raw := range []string{"http://public.example/test", "https://public.example/test"} {
		r, _ := http.NewRequest("POST", raw, bytes.NewReader(payload))
		if strings.HasPrefix(raw, "http:") {
			r.Header.Set("Proxy-Authorization", "must-not-leak")
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != fmt.Sprintf("%x", sha256.Sum256(payload)) {
			t.Fatal("proxy payload", resp.Status, string(body))
		}
	}
	if requests.Load() != 2 {
		t.Fatal("unexpected retry/replay")
	}
}
func TestApplicationProxySOCKSAndRefusal(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "through-exit") }))
	defer backend.Close()
	var called atomic.Int64
	addr := startProxyFixture(t, "socks5", func(ctx context.Context, address string) (net.Conn, error) {
		called.Add(1)
		if address != "target.example:80" {
			return nil, fmt.Errorf("refused")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", backend.Listener.Addr().String())
	})
	connect := func(cmd byte) net.Conn {
		c, e := net.Dial("tcp", addr)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte{5, 1, 0})
		r := make([]byte, 2)
		io.ReadFull(c, r)
		if !bytes.Equal(r, []byte{5, 0}) {
			t.Fatal(r)
		}
		host := "target.example"
		c.Write(append(append([]byte{5, cmd, 0, 3, byte(len(host))}, []byte(host)...), 0, 80))
		return c
	}
	c := connect(1)
	r := make([]byte, 10)
	io.ReadFull(c, r)
	if r[1] != 0 {
		t.Fatal(r)
	}
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: target.example\r\nConnection: close\r\n\r\n")
	response, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	c.Close()
	if string(body) != "through-exit" {
		t.Fatal(string(body))
	}
	c = connect(3)
	io.ReadFull(c, r)
	c.Close()
	if r[1] != 7 || called.Load() != 1 {
		t.Fatal("unsupported UDP command dialed backend")
	}
}
