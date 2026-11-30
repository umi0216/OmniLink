package app

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/coder/websocket"
)

// Retain the deployed relay's bounded message contract. A reliable byte-stream
// executor may write a much larger cipher record; its transport fragments that
// record into messages and NetConn reconstructs the byte stream at the peer.
// Datagram executors must preserve their own message boundaries instead.
const peerRelayMessageLimit = 2048

func peerStreamConn(ctx context.Context, ws *websocket.Conn) net.Conn {
	c := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	// NetConn disables read limits internally. Restore the relay's actual limit.
	ws.SetReadLimit(peerRelayMessageLimit)
	return &peerChunkedStream{Conn: c}
}

type peerChunkedStream struct {
	net.Conn
	writes sync.Mutex
}

func (c *peerChunkedStream) Write(p []byte) (int, error) {
	c.writes.Lock()
	defer c.writes.Unlock()
	total := 0
	for len(p) > 0 {
		size := min(len(p), peerRelayMessageLimit)
		n, err := c.Conn.Write(p[:size])
		total += n
		if err != nil {
			return total, err
		}
		if n != size {
			return total, io.ErrShortWrite
		}
		p = p[size:]
	}
	return total, nil
}
