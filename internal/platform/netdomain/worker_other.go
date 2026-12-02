//go:build !linux

package netdomain

import (
	"context"
	"errors"
)

func RunWorker(context.Context) error { return errors.New("isolated network domains require Linux") }

func RunManager(context.Context, ManagerConfig) error {
	return errors.New("isolated network domains require Linux")
}
