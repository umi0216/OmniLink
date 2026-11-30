package ipsec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// LocalError identifies a helper/dependency/authorization failure, not a failed
// peer path. Callers must not downgrade the selected carrier for this error.
type LocalError struct{ Err error }

func (e *LocalError) Error() string { return "IPsec local executor: " + e.Err.Error() }
func (e *LocalError) Unwrap() error { return e.Err }

func unixHTTP(socket string) (*http.Client, *http.Transport) {
	t := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
	}}
	return &http.Client{Transport: t}, t
}

func Check(ctx context.Context, socket string) bool {
	if socket == "" {
		return false
	}
	c, t := unixHTTP(socket)
	defer t.CloseIdleConnections()
	r, e := http.NewRequestWithContext(ctx, "GET", "http://network.local/ipsec/status", nil)
	if e != nil {
		return false
	}
	resp, e := c.Do(r)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	var s struct {
		Available bool `json:"available"`
		Version   int  `json:"version"`
	}
	return resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&s) == nil && s.Available && s.Version == 1
}

// Client owns one ephemeral broker session. Each renewal obtains a fresh
// authority-bounded deadline; mere process liveness cannot extend a grant.
type Client struct {
	ctx     context.Context
	cancel  context.CancelFunc
	ws      *websocket.Conn
	carrier io.ReadWriteCloser
	packets chan []byte
	ready   chan error
	wg      sync.WaitGroup
	mu      sync.Mutex
	err     error
}

func Dial(parent, setup context.Context, socket string, spec Spec, carrier io.ReadWriteCloser, lease func() (time.Time, error)) (*Client, error) {
	if e := spec.Validate(); e != nil {
		return nil, &LocalError{e}
	}
	until, e := lease()
	if e != nil {
		return nil, &LocalError{e}
	}
	h, t := unixHTTP(socket)
	defer t.CloseIdleConnections()
	ws, _, e := websocket.Dial(setup, "ws://network.local/ipsec/session", &websocket.DialOptions{HTTPClient: h})
	if e != nil {
		return nil, &LocalError{errors.New("manager unavailable")}
	}
	ws.SetReadLimit(MaxDatagram + 1)
	if e = wsjson.Write(setup, ws, StartRequest{Spec: spec, Until: until}); e != nil {
		ws.CloseNow()
		return nil, &LocalError{e}
	}
	var accepted SessionState
	if e = wsjson.Read(setup, ws, &accepted); e != nil || !accepted.Accepted {
		ws.CloseNow()
		return nil, &LocalError{errors.New("manager rejected session")}
	}
	ctx, cancel := context.WithCancel(parent)
	c := &Client{ctx: ctx, cancel: cancel, ws: ws, carrier: carrier, packets: make(chan []byte, 64), ready: make(chan error, 1)}
	stop := context.AfterFunc(ctx, func() { ws.CloseNow(); carrier.Close() })
	c.wg.Add(4)
	go func() { defer c.wg.Done(); <-ctx.Done(); stop(); ws.CloseNow(); carrier.Close() }()
	go c.receive()
	go c.sendCarrier()
	go func() {
		defer c.wg.Done()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				until, e := lease()
				if e != nil {
					c.fail(&LocalError{e})
					return
				}
				data, _ := json.Marshal(LeaseRequest{Until: until})
				if e = c.write(LeaseMessage, data); e != nil {
					c.fail(&LocalError{e})
					return
				}
			}
		}
	}()
	select {
	case e = <-c.ready:
	case <-setup.Done():
		e = setup.Err()
	case <-ctx.Done():
		e = c.failure()
	}
	if e != nil {
		c.Close()
		return nil, e
	}
	return c, nil
}
func (c *Client) fail(e error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = e
	}
	c.mu.Unlock()
	c.cancel()
}
func (c *Client) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return c.ctx.Err()
}
func (c *Client) write(kind byte, data []byte) error {
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageBinary, append([]byte{kind}, data...))
}
func (c *Client) sendCarrier() {
	defer c.wg.Done()
	b := make([]byte, MaxDatagram+1)
	for {
		n, e := c.carrier.Read(b)
		if e != nil {
			c.fail(e)
			return
		}
		if n < 1 || n > MaxDatagram {
			c.fail(errors.New("invalid IPsec carrier datagram"))
			return
		}
		if e = c.write(CarrierMessage, b[:n]); e != nil {
			c.fail(&LocalError{e})
			return
		}
	}
}
func (c *Client) receive() {
	defer c.wg.Done()
	for {
		kind, b, e := c.ws.Read(c.ctx)
		if e != nil {
			c.fail(&LocalError{errors.New("manager session closed")})
			return
		}
		if kind == websocket.MessageText {
			var state SessionState
			if json.Unmarshal(b, &state) != nil || !state.Ready {
				c.fail(&LocalError{errors.New("security association failed")})
				return
			}
			select {
			case c.ready <- nil:
			default:
			}
			continue
		}
		if kind != websocket.MessageBinary || len(b) < 2 {
			c.fail(&LocalError{errors.New("invalid manager message")})
			return
		}
		switch b[0] {
		case PacketMessage:
			if len(b)-1 > MTU {
				c.fail(&LocalError{errors.New("oversized packet")})
				return
			}
			select {
			case c.packets <- b[1:]:
			case <-c.ctx.Done():
				return
			default: /* bounded data-plane drop */
			}
		case CarrierMessage:
			n, e := c.carrier.Write(b[1:])
			if e != nil || n != len(b)-1 {
				if e == nil {
					e = io.ErrShortWrite
				}
				c.fail(e)
				return
			}
		default:
			c.fail(&LocalError{errors.New("unknown manager message")})
			return
		}
	}
}
func (c *Client) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, c.failure()
	case b := <-c.packets:
		return b, nil
	}
}
func (c *Client) WritePacket(ctx context.Context, b []byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if len(b) == 0 || len(b) > MTU {
		return errors.New("invalid IPsec packet length")
	}
	if e := c.write(PacketMessage, b); e != nil {
		return &LocalError{e}
	}
	return nil
}
func (c *Client) Close() error {
	c.cancel()
	c.ws.CloseNow()
	c.carrier.Close()
	c.wg.Wait()
	return nil
}
