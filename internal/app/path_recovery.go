package app

import (
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

const pathRecoveryDelay = time.Minute

type peerPathFailure struct{ error }

func (e *peerPathFailure) Unwrap() error { return e.error }

type nodePathConn struct {
	net.Conn
	path *nodePath
}

// Retire only the path actually used by a failed operation. A delayed failure
// from an older path must not cancel its replacement. This is local observation,
// never an authoritative mutation and never a relaxation of forced path policy.
func (g *Gateway) retireNodePath(id string, path *nodePath) {
	g.mu.Lock()
	if path == nil || g.paths[id] != path {
		g.mu.Unlock()
		return
	}
	delete(g.paths, id)
	g.pathCooldown[id] = time.Now().Add(pathRecoveryDelay)
	g.pathErrors[id] = "数据路径失效；自动模式暂用 HTTPS 中继"
	t := g.reverseTransports[id]
	g.mu.Unlock()
	path.cancel()
	if t != nil {
		t.CloseIdleConnections()
	}
}

type nodePathTransport struct {
	base    *http.Transport
	gateway *Gateway
	node    string
}

func (t *nodePathTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var mu sync.Mutex
	var used *nodePath
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		mu.Lock()
		defer mu.Unlock()
		used = nil
		if c, ok := info.Conn.(*nodePathConn); ok {
			used = c.path
		}
	}}
	response, err := t.base.RoundTrip(r.WithContext(httptrace.WithClientTrace(r.Context(), trace)))
	if err != nil && r.Context().Err() == nil {
		mu.Lock()
		path := used
		mu.Unlock()
		t.gateway.retireNodePath(t.node, path)
	}
	// No application request is replayed here, including POST or file uploads.
	return response, err
}
