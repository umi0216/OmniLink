//go:build !linux

package network

import (
	"context"
	"errors"
)

type HelperConfig struct {
	AllowSiteRouting bool   `json:"allow_site_routing,omitempty"`
	AllowKernelGuard bool   `json:"allow_kernel_guard,omitempty"`
	ServiceUID       int    `json:"service_uid"`
	ServiceGID       int    `json:"service_gid"`
	Socket           string `json:"socket"`
	StateDirectory   string `json:"state_directory"`
	ConfirmSeconds   int    `json:"confirm_seconds"`
}

func RunHelper(context.Context, HelperConfig) error {
	return errors.New("network helper requires Linux")
}
