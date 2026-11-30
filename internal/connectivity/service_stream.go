package connectivity

import (
	"context"
	"net"
)

// ServiceStreamClient describes authenticated reliable streams to authorized
// targets, independent of local Proxy or explicitly adapted Packet acquisition.
// It is not a Packet/Frame transport and cannot claim their native capabilities.
type ServiceStreamClient interface {
	Dial(context.Context, string) (net.Conn, error)
	Probe(context.Context) error
	Wait() error
	Close() error
}

type StreamServiceOptions struct {
	Current func() error
	Dial    func(context.Context, string) (net.Conn, error)
	Ready   func()
}
