package app

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stalledPeerWriter struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	resume  chan struct{}
}

func (w *stalledPeerWriter) Write(p []byte) (int, error) {
	close(w.writing)
	<-w.resume
	return w.ResponseRecorder.Write(p)
}
func TestSlowPeerReportResponseDoesNotBlockRegistration(t *testing.T) {
	g, _ := enrollmentFixture(t)
	if err := g.store.update(func(d *DiskState) error {
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "slow", Token: "slow-token"}, EnrolledNode{ID: "fast", Token: "fast-token"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	request := func(id string) *http.Request {
		r := httptest.NewRequest("POST", "/node-api/peer-config", strings.NewReader(`{}`))
		r.Header.Set("X-Node-ID", id)
		r.Header.Set("Authorization", "Bearer "+id+"-token")
		return r
	}
	w := &stalledPeerWriter{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); g.peerConfig(w, request("slow")) }()
	defer func() { close(w.resume); <-done }()
	select {
	case <-w.writing:
	case <-time.After(time.Second):
		t.Fatal("first response not reached")
	}
	other := make(chan int, 1)
	go func() { r := httptest.NewRecorder(); g.peerConfig(r, request("fast")); other <- r.Code }()
	select {
	case code := <-other:
		if code != 200 {
			t.Fatal(code)
		}
	case <-time.After(time.Second):
		t.Fatal("slow report reader held enrollment lock")
	}
}

type stalledPeerUpgrade struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	resume  chan struct{}
	conn    net.Conn
}

func (w *stalledPeerUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	close(w.entered)
	<-w.resume
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}
func TestPeerHandshakeDoesNotBlockRevocation(t *testing.T) {
	g, _ := enrollmentFixture(t)
	rule := PeerRule{ID: "slow-upgrade", Provider: "provider", Consumer: "consumer", Service: "echo", Protocol: "tcp", Enabled: true, Revision: "revision"}
	if err := g.store.update(func(d *DiskState) error {
		d.Nodes = append(d.Nodes, EnrolledNode{ID: "provider", Token: "p"}, EnrolledNode{ID: "consumer", Token: "c"})
		d.PeerRules = append(d.PeerRules, rule)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	g.peering.catalog["provider"] = peerReport{Services: []TCPService{{ID: "echo", Name: "echo", Target: "127.0.0.1:9999", Enabled: true}}}
	g.peering.seen["provider"] = time.Now()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	w := &stalledPeerUpgrade{httptest.NewRecorder(), make(chan struct{}), make(chan struct{}), a}
	r := httptest.NewRequest("GET", "/node-api/peer/slow-upgrade?revision=revision", nil)
	r.SetPathValue("id", rule.ID)
	for k, v := range map[string]string{"X-Node-ID": "consumer", "Authorization": "Bearer c", "Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="} {
		r.Header.Set(k, v)
	}
	done := make(chan struct{})
	go func() { defer close(done); g.connectPeer(w, r) }()
	defer func() {
		close(w.resume)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("revoked upgrade retained")
		}
	}()
	select {
	case <-w.entered:
	case <-time.After(time.Second):
		t.Fatal("handshake not reached", w.Code, w.Body.String())
	}
	revoked := make(chan error, 1)
	go func() {
		g.enrollMu.Lock()
		defer g.enrollMu.Unlock()
		revoked <- g.store.update(func(d *DiskState) error { d.PeerRules = nil; return nil })
	}()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake held enrollment lock")
	}
}
