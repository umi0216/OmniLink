package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestInternalChannelScopesAndReplay(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	a, _ := NewChannel("a", "test-internal-network", key, func() []Peer { return nil })
	b, _ := NewChannel("b", "test-internal-network", other, func() []Peer {
		return []Peer{{ID: "a", PublicKey: base64.RawURLEncoding.EncodeToString(pub), Roles: []string{"coordinator"}}}
	})
	newRequest := func() *http.Request {
		r := httptest.NewRequest("POST", InternalPrefix+"state", bytes.NewBufferString(`{"operation":"read"}`))
		r.Header, _ = a.Headers("b", r.Method, r.URL.RequestURI(), []byte(`{"operation":"read"}`))
		return r
	}
	for _, alter := range []func(*http.Request){
		func(r *http.Request) { r.Method = "DELETE" },
		func(r *http.Request) { r.URL.Path = InternalPrefix + "members" },
		func(r *http.Request) { r.Header.Set("X-Omnilink-To", "another") },
		func(r *http.Request) { r.Body = io.NopCloser(bytes.NewBufferString(`{"operation":"write"}`)) },
	} {
		r := newRequest()
		alter(r)
		if _, err := b.Authenticate(r); err == nil {
			t.Fatal("accepted altered proof")
		}
	}
	r := newRequest()
	peer, err := b.Authenticate(r)
	if err != nil || !peer.Has("coordinator") || peer.Has("controller") {
		t.Fatal(peer, err)
	}
	if _, err := b.Authenticate(r); err == nil {
		t.Fatal("replay accepted")
	}
	r = newRequest()
	b.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := b.Authenticate(r); err == nil {
		t.Fatal("expired proof accepted")
	}
	_ = context.Background()
}

func TestInternalChannelPinnedRequest(t *testing.T) {
	apub, akey, _ := ed25519.GenerateKey(nil)
	bpub, bkey, _ := ed25519.GenerateKey(nil)
	b, _ := NewChannel("b", "test-internal-network", bkey, func() []Peer {
		return []Peer{{ID: "a", PublicKey: base64.RawURLEncoding.EncodeToString(apub), Roles: []string{"controller"}}}
	})
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := b.Authenticate(r); err != nil {
			http.Error(w, err.Error(), 401)
			return
		}
		io.Copy(w, r.Body)
	}))
	defer s.Close()
	sum := sha256.Sum256(s.Certificate().Raw)
	a, _ := NewChannel("a", "test-internal-network", akey, func() []Peer {
		return []Peer{{ID: "b", URL: s.URL, Pin: hex.EncodeToString(sum[:]), PublicKey: base64.RawURLEncoding.EncodeToString(bpub), Roles: []string{"controller"}}}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r, err := a.Request(ctx, "b", "POST", InternalPrefix+"state", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil || string(data) != "payload" {
		t.Fatal(string(data), err)
	}
}
