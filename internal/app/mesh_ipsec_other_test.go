//go:build !linux

package app

import (
	"context"
	"testing"
)

func setupNativeIPsecTest(t *testing.T, _ context.Context, _ *ClientManager, _ PeerRule) {
	t.Skip("IPsec kernel requires Linux")
}
