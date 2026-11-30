//go:build !linux

package ipsec

import (
	"context"
	"errors"
)

func RunWorker(context.Context) error { return errors.New("isolated IPsec requires Linux") }
