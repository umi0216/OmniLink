package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"stunturn/internal/model"
	"stunturn/internal/transport/ipstack"
)

func ValidateNetwork(s model.Service) error {
	if s.Target != "" || s.Name == "" || len(s.Name) > 100 || len(s.ID) > 64 || len(s.Hosts) != 1 || s.Hosts[0] != "*" || len(s.Ports) > 64 {
		return errors.New("整机出口需要名称和公网目标策略 *；端口留空代表全部 TCP/UDP 端口")
	}
	for _, p := range s.Ports {
		if p == 0 {
			return errors.New("无效出口端口")
		}
	}
	return nil
}
func ServePacketNetwork(ctx context.Context, c net.Conn, service model.Service, dial func(context.Context, string, string) (net.Conn, error)) {
	ServePackets(ctx, c, StaticPolicy(service), dial)
}
func ServePackets(ctx context.Context, c net.Conn, policy *Enforcer, dial func(context.Context, string, string) (net.Conn, error)) {
	ipstack.Forward(ctx, c, func(network, address string) error { return policy.Check(network, address, netip.Addr{}) }, func(ctx context.Context, network, address string) (net.Conn, error) {
		return policy.Dial(ctx, network, address, net.DefaultResolver, dial)
	})
}
