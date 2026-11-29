//go:build !linux

package tun

import (
	"context"
	"errors"
)

type Config struct {
	Interface string `json:"interface"`
	Endpoint  string `json:"endpoint"`
}

func Run(context.Context, Config) error {
	return errors.New("whole-device TUN currently requires Linux")
}
