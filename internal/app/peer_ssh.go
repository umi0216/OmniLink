package app

import (
	"context"
	"net"
	"stunturn/internal/connectivity"
)

func (m *ClientManager) servePeerSSH(ctx context.Context, p PeerRule, provider bool, carrier net.Conn, key *connectivity.SSHKey, remote, id string) error {
	return m.servePeerStream(ctx, p, provider, carrier, id, peerStreamProtocol{
		security: "SSH",
		client: func(ctx context.Context, c net.Conn) (connectivity.ServiceStreamClient, error) {
			return connectivity.NewSSHClient(ctx, c, key, remote)
		},
		serve: func(ctx context.Context, c net.Conn, o connectivity.StreamServiceOptions) error {
			return connectivity.ServeSSH(ctx, c, key, remote, o)
		},
	})
}
