package app

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"stunturn/internal/transport/mux"
)

func recoverySession(t *testing.T, handle func(net.Conn)) *yamux.Session {
	t.Helper()
	a, b := net.Pipe()
	client, err := yamux.Client(a, mux.Config())
	if err != nil {
		t.Fatal(err)
	}
	server, err := yamux.Server(b, mux.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return client
}

func TestFailedNodeRequestRetiresPathWithoutReplay(t *testing.T) {
	g := newTestGateway(t)
	const id = "recovery-node"
	var accelerated, relayed atomic.Int32
	broken := recoverySession(t, func(c net.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err == nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			accelerated.Add(1)
		}
		// Mutation may already have been applied; disconnect before its response.
	})
	base := recoverySession(t, func(c net.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		relayed.Add(1)
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})
	path := &nodePath{session: broken, cancel: func() { broken.Close() }}
	g.paths[id] = path
	g.reverse[id] = &reverseNode{session: base}
	transport := g.nodeTransport(id, NodePolicy{reverse: true})
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	if _, err := client.Post("http://node.invalid/action", "text/plain", strings.NewReader("apply")); err == nil {
		t.Fatal("lost response reported success")
	}
	if accelerated.Load() != 1 || relayed.Load() != 0 {
		t.Fatal("failed mutation replayed", accelerated.Load(), relayed.Load())
	}
	g.mu.RLock()
	retired := g.paths[id] == nil && time.Now().Before(g.pathCooldown[id])
	g.mu.RUnlock()
	if !retired {
		t.Fatal("broken path still selected")
	}
	r, err := client.Get("http://node.invalid/status")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if data, _ := io.ReadAll(r.Body); string(data) != "ok" || relayed.Load() != 1 {
		t.Fatal("next request did not use base path")
	}
	if err := g.store.update(func(d *DiskState) error {
		d.Nodes = append(d.Nodes, EnrolledNode{ID: id, PathMode: "direct"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if c, err := g.dialNodeStream(context.Background(), id); err == nil {
		c.Close()
		t.Fatal("forced mode used relay during cooldown")
	}
}

func TestLateNodePathFailurePreservesReplacement(t *testing.T) {
	g := newTestGateway(t)
	var cancelled atomic.Bool
	old := &nodePath{cancel: func() { t.Error("old path cancelled twice") }}
	next := &nodePath{cancel: func() { cancelled.Store(true) }}
	g.paths["node"] = next
	g.retireNodePath("node", old)
	if cancelled.Load() || g.paths["node"] != next || !g.pathCooldown["node"].IsZero() {
		t.Fatal("late error affected replacement")
	}
}
