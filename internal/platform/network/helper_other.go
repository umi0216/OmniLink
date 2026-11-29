//go:build !linux

package network

import (
	"context"
	"errors"
)

type HelperConfig struct {
	ServiceUID     int    `json:"service_uid"`
	ServiceGID     int    `json:"service_gid"`
	Socket         string `json:"socket"`
	StateDirectory string `json:"state_directory"`
	ConfirmSeconds int    `json:"confirm_seconds"`
}

func RunHelper(context.Context, HelperConfig) error {
	return errors.New("network helper requires Linux")
}
