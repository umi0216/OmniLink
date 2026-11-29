package app

import (
	"context"
	"net"
	"time"

	"stunturn/internal/egress"
)

func (m *ClientManager) serveExit(ctx context.Context, c net.Conn, id string) {
	var service TCPService
	for _, s := range m.peerReport().Services {
		if s.ID == id && s.Kind == "exit" && s.Enabled {
			service = s
			break
		}
	}

	egress.Serve(ctx, c, service)
}

func (m *ClientManager) servePacketExit(ctx context.Context, c net.Conn, id string) {
	var service TCPService
	for _, s := range m.peerReport().Services {
		if s.ID == id && s.Kind == "network-exit" && s.Enabled {
			service = s
			break
		}
	}
	if service.ID == "" {
		return
	}
	egress.ServePacketNetwork(ctx, c, service, (&net.Dialer{Timeout: 8 * time.Second}).DialContext)
}
