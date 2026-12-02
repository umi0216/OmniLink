package netdomain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"stunturn/internal/platform/netns"
	"stunturn/internal/transport/packet"
	"sync"
	"time"
)

// Client addresses one verified namespace generation through a trusted Unix
// socket. It never follows a redirect, inherits a proxy, or falls back to host.
type Client struct {
	Socket    string
	Reference netns.Ref
	// ViaManager selects the fixed UID-authenticated Network Manager route.
	// False is used only for a root-private direct worker socket.
	ViaManager bool
}

func (c Client) path(action string) string {
	if c.ViaManager {
		return "/domains/" + c.Reference.Scope.Key() + "/" + c.Reference.Generation + "/" + action
	}
	return "/" + action
}

func (c Client) http() (*http.Client, *http.Transport, error) {
	if !filepath.IsAbs(c.Socket) {
		return nil, nil, errors.New("absolute namespace socket required")
	}
	t := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", c.Socket)
	}}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, t, nil
}
func (c Client) headers() http.Header {
	h := make(http.Header)
	h.Set(ScopeHeader, c.Reference.Scope.Key())
	h.Set(GenerationHeader, c.Reference.Generation)
	return h
}
func (c Client) Call(parent context.Context, action string, input, output any) error {
	method := "POST"
	switch action {
	case "status", "firewall":
		method = "GET"
	case "plan", "apply", "confirm", "recover", "lease", "dns":
	default:
		return errors.New("unsupported namespace action")
	}
	if err := c.Reference.Validate(); err != nil {
		return err
	}
	return c.call(parent, method, c.path(action), input, output)
}

// Manage reaches only the fixed domain lifecycle API on Network Manager.
func Manage(ctx context.Context, socket, action string, input, output any) error {
	method, path := "POST", "/domains/"+action
	switch action {
	case "list":
		method, path = "GET", "/domains"
	case "create", "remove":
	default:
		return errors.New("unsupported namespace lifecycle action")
	}
	return (Client{Socket: socket}).call(ctx, method, path, input, output)
}

func (c Client) call(parent context.Context, method, path string, input, output any) error {
	client, transport, err := c.http()
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	var b []byte
	if input != nil {
		b, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	if len(b) > 1<<20 {
		return errors.New("namespace request exceeds limit")
	}
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, "http://network-domain"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header = c.headers()
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 4<<20 {
		return errors.New("namespace response exceeds limit")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("namespace action rejected (%d): %s", resp.StatusCode, data)
	}
	if output != nil {
		return json.Unmarshal(data, output)
	}
	return nil
}

type socketEndpoint struct {
	ctx    context.Context
	ws     *websocket.Conn
	cancel context.CancelFunc
	stop   func() bool
	once   sync.Once
}

func (c Client) Attach(parent, setup context.Context, req AttachRequest) (packet.Endpoint, error) {
	if err := c.Reference.Validate(); err != nil {
		return nil, err
	}
	client, transport, err := c.http()
	if err != nil {
		return nil, err
	}
	defer transport.CloseIdleConnections()
	ws, _, err := websocket.Dial(setup, "ws://network-domain"+c.path("packets"), &websocket.DialOptions{HTTPClient: client, HTTPHeader: c.headers()})
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(65535)
	if err = wsjson.Write(setup, ws, req); err != nil {
		ws.CloseNow()
		return nil, err
	}
	var state AttachState
	if err = wsjson.Read(setup, ws, &state); err != nil {
		ws.CloseNow()
		return nil, err
	}
	if !state.Accepted {
		ws.CloseNow()
		return nil, errors.New(state.Error)
	}
	ctx, cancel := context.WithCancel(parent)
	ep := &socketEndpoint{ctx: ctx, ws: ws, cancel: cancel}
	ep.stop = context.AfterFunc(ctx, func() { ws.CloseNow() })
	return ep, nil
}
func (e *socketEndpoint) ReadPacket() ([]byte, error) {
	kind, data, err := e.ws.Read(e.ctx)
	if err == nil && (kind != websocket.MessageBinary || len(data) < 20 || len(data) > 65535) {
		err = errors.New("invalid namespace packet frame")
	}
	return data, err
}
func (e *socketEndpoint) WritePacket(p []byte) error {
	if len(p) < 20 || len(p) > 65535 {
		return errors.New("invalid namespace packet length")
	}
	ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	defer cancel()
	return e.ws.Write(ctx, websocket.MessageBinary, p)
}
func (e *socketEndpoint) Close() error {
	e.once.Do(func() { e.cancel(); e.stop(); e.ws.CloseNow() })
	return nil
}
