//go:build linux

package connectivity

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestICETCPUnderlayTLSBulkAndSegmentPolicy(t *testing.T) {
	payload := bytes.Repeat([]byte("encrypted TURN-sized frames"), 8192)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(io.LimitReader(r.Body, int64(len(payload)+1)))
		if err != nil || !bytes.Equal(data, payload) {
			http.Error(w, "incomplete", 400)
			return
		}
		w.Write(data)
	}))
	defer server.Close()
	n, err := newICENet()
	if err != nil {
		t.Fatal(err)
	}
	address, _ := net.ResolveTCPAddr("tcp4", server.Listener.Addr().String())
	c, err := n.DialTCP("tcp4", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mss int
	var optionErr error
	if err = raw.Control(func(fd uintptr) { mss, optionErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG) }); err != nil || optionErr != nil || mss > 1200 || mss < 536 {
		t.Fatalf("TURN socket MSS %d: %v %v", mss, err, optionErr)
	}
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	tlsConn := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	defer tlsConn.Close()
	if err = tlsConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest("POST", server.URL, bytes.NewReader(payload))
	if err = request.Write(tlsConn); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConn), request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	got, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || !bytes.Equal(got, payload) {
		t.Fatal("TLS bulk corrupted", err, response.StatusCode)
	}
}
