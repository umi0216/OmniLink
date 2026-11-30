package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"stunturn/internal/httpx"
	"stunturn/internal/transport/mux"
)

type reverseNode struct{ session *yamux.Session }

func (g *Gateway) connectNode(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("节点身份无效"))
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	conn := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
	ws.SetReadLimit(1 << 20)
	sess, err := yamux.Client(conn, mux.Config())
	if err != nil {
		return
	}
	defer sess.Close()
	go func() {
		if stream, err := sess.AcceptStream(); err == nil {
			_ = stream.Close()
			_ = sess.Close()
		}
	}()
	link := &reverseNode{session: sess}
	g.enrollMu.Lock()
	_, valid := g.enrolledIdentity(r)
	if !valid {
		g.enrollMu.Unlock()
		return
	}
	g.mu.Lock()
	old := g.reverse[node.ID]
	g.reverse[node.ID] = link
	priorTransport := g.reverseTransports[node.ID]
	g.leases[node.ID] = Lease{Name: node.Name, SeenAt: g.now(), Expires: g.now().Add(30 * time.Second)}
	g.mu.Unlock()
	g.enrollMu.Unlock()
	if priorTransport != nil {
		priorTransport.CloseIdleConnections()
	}
	if old != nil {
		_ = old.session.Close()
	}
	g.wakeProbes()
	select {
	case <-sess.CloseChan():
	case <-r.Context().Done():
	}
	g.mu.Lock()
	if g.reverse[node.ID] == link {
		delete(g.reverse, node.ID)
		l := g.leases[node.ID]
		l.Expires = time.Time{}
		g.leases[node.ID] = l
	}
	g.mu.Unlock()
	g.wakeProbes()
}
func (g *Gateway) nodeHeartbeat(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("节点身份无效"))
		return
	}
	g.mu.Lock()
	connected := g.reverse[node.ID] != nil && !g.reverse[node.ID].session.IsClosed()
	if connected {
		g.leases[node.ID] = Lease{Name: node.Name, SeenAt: g.now(), Expires: g.now().Add(30 * time.Second)}
	}
	g.mu.Unlock()
	if !connected {
		httpx.Error(w, 409, errors.New("连接已断开，请重新连接"))
		return
	}
	var view NodeView
	for _, n := range g.nodes() {
		if n.ID == node.ID {
			view = n
			break
		}
	}
	if g.plane != nil && g.plane.active {
		view.AuthorizationIssued = time.Now()
		view.AuthorizationUntil = g.plane.until()
	}
	httpx.Reply(w, 200, map[string]any{"ok": true, "node": view})
}
func (g *Gateway) disconnectNode(id string) {
	g.closePeerNode(id)
	g.mu.Lock()
	link := g.reverse[id]
	path := g.paths[id]
	delete(g.paths, id)
	delete(g.pathCooldown, id)
	delete(g.reverse, id)
	priorTransport := g.reverseTransports[id]
	delete(g.reverseTransports, id)
	l := g.leases[id]
	l.Expires = time.Time{}
	g.leases[id] = l
	g.mu.Unlock()
	if priorTransport != nil {
		priorTransport.CloseIdleConnections()
	}
	if link != nil {
		_ = link.session.Close()
	}
	if path != nil {
		path.cancel()
	}
	g.wakeProbes()
}
func (g *Gateway) closeReverse() {
	g.mu.RLock()
	ids := []string{}
	for id := range g.reverse {
		ids = append(ids, id)
	}
	for id := range g.paths {
		ids = append(ids, id)
	}
	g.mu.RUnlock()
	for _, id := range ids {
		g.disconnectNode(id)
	}
}
func (g *Gateway) nodeTransport(id string, p NodePolicy) http.RoundTripper {
	if !p.reverse {
		return g.client.Transport
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if t := g.reverseTransports[id]; t != nil {
		return &nodePathTransport{base: t, gateway: g, node: id}
	}
	t := httpx.Transport()
	t.ForceAttemptHTTP2 = false
	t.MaxConnsPerHost = 32
	t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return g.dialNodeStream(ctx, id)
	}
	g.reverseTransports[id] = t
	return &nodePathTransport{base: t, gateway: g, node: id}
}
func nodeURL(p NodePolicy) (*url.URL, error) {
	if p.reverse {
		return url.Parse(p.AgentURL)
	}
	return parseTarget(p.AgentURL, true)
}
