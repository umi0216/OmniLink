//go:build !linux

package network

import (
	"context"
	"errors"
)

func RunIPsecManager(context.Context, IPsecManagerConfig) error {
	return errors.New("IPsec broker requires Linux")
}
