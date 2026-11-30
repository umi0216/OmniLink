//go:build linux

package ipsec

import (
	"context"
	"encoding/json"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"net"
	"net/http"
	"stunturn/internal/httpx"
	"sync"
	"time"
)

// Handler is served exclusively through Network Manager's root-only broker
// socket. Keys travel only over local IPC and never enter its status endpoint.
func Handler(parent context.Context, m *Manager, handlers *sync.WaitGroup) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, 200, map[string]any{"available": Available(), "sessions": m.Count(), "maximum": MaxSessions, "version": 1})
	})
	mux.HandleFunc("GET /session", func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		ws, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		defer ws.CloseNow()
		ws.SetReadLimit(16384)
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		abort := context.AfterFunc(ctx, func() { ws.CloseNow() })
		defer abort()
		setup, stop := context.WithTimeout(ctx, 3*time.Second)
		var request StartRequest
		e = wsjson.Read(setup, ws, &request)
		stop()
		if e != nil {
			return
		}
		s, e := m.Start(request.Spec, request.Until)
		if e != nil {
			reply, c := context.WithTimeout(ctx, time.Second)
			defer c()
			_ = wsjson.Write(reply, ws, SessionState{Error: e.Error()})
			return
		}
		var workers sync.WaitGroup
		defer func() { cancel(); ws.CloseNow(); s.Close(); workers.Wait() }()
		writeState := func(state SessionState) error {
			c, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			return wsjson.Write(c, ws, state)
		}
		if writeState(SessionState{Accepted: true}) != nil {
			return
		}
		send := func(kind byte, conn net.Conn, maxSize int) {
			defer workers.Done()
			defer cancel()
			buffer := make([]byte, maxSize+1)
			for {
				n, e := conn.Read(buffer)
				if e != nil || n == 0 || n > maxSize {
					return
				}
				data := append([]byte{kind}, buffer[:n]...)
				c, stop := context.WithTimeout(ctx, 5*time.Second)
				e = ws.Write(c, websocket.MessageBinary, data)
				stop()
				if e != nil {
					return
				}
			}
		}
		workers.Add(4)
		go send(PacketMessage, s.Packets, MTU)
		go send(CarrierMessage, s.Wire, MaxDatagram)
		go func() {
			defer workers.Done()
			select {
			case <-ctx.Done():
			case <-s.Done():
				cancel()
			}
		}()
		go func() {
			defer workers.Done()
			select {
			case <-ctx.Done():
				return
			case e := <-s.Ready():
				if e != nil {
					_ = writeState(SessionState{Error: "IPsec security association failed"})
					cancel()
					return
				}
				if writeState(SessionState{Ready: true}) != nil {
					cancel()
				}
			}
		}()
		for {
			kind, data, e := ws.Read(ctx)
			if e != nil {
				return
			}
			if kind != websocket.MessageBinary || len(data) < 2 {
				return
			}
			var conn net.Conn
			switch data[0] {
			case PacketMessage:
				if len(data)-1 > MTU {
					return
				}
				conn = s.Packets
			case CarrierMessage:
				if len(data)-1 > MaxDatagram {
					return
				}
				conn = s.Wire
			case LeaseMessage:
				if len(data) > 128 {
					return
				}
				var lease LeaseRequest
				if json.Unmarshal(data[1:], &lease) != nil || s.Renew(lease.Until) != nil {
					return
				}
				continue
			default:
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			n, e := conn.Write(data[1:])
			if e != nil || n != len(data)-1 {
				return
			}
		}
	})
	return mux
}
