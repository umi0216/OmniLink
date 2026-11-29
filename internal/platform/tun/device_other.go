//go:build !linux

package tun

import (
	"errors"
	"stunturn/internal/transport/packet"
)

func Open(string) (packet.Endpoint, error) {
	return nil, errors.New("native TUN currently requires Linux")
}
