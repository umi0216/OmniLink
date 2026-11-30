//go:build !linux

package tap

import (
	"errors"
	"stunturn/internal/transport/frame"
)

func Open(string) (frame.Endpoint, error) {
	return nil, errors.New("managed TAP unavailable on this platform")
}
