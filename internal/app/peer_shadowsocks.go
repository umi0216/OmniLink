package app

import (
	"context"
	"net"
	"stunturn/internal/connectivity"
)

func (m *ClientManager) servePeerShadowsocks(ctx context.Context, p PeerRule, provider bool, c net.Conn, secret, id string) error {
	return m.servePeerStream(ctx, p, provider, c, id, peerStreamProtocol{
		security: "Shadowsocks",
		client: func(ctx context.Context, c net.Conn) (connectivity.ServiceStreamClient, error) {
			return connectivity.NewShadowsocksClient(ctx, c, secret)
		},
		serve: func(ctx context.Context, c net.Conn, o connectivity.StreamServiceOptions) error {
			return connectivity.ServeShadowsocks(ctx, c, secret, o)
		},
	})
}
