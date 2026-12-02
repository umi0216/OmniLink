//go:build !linux

package network

import (
	"context"
	"errors"
)

type HelperConfig struct {
	AllowServerFirewall    bool   `json:"allow_server_firewall,omitempty"`
	FirewallConfirmSeconds int    `json:"firewall_confirm_seconds,omitempty"`
	AllowHostNetworks      bool   `json:"allow_host_networks,omitempty"`
	IPsecSocket            string `json:"ipsec_socket,omitempty"`
	DomainSocket           string `json:"domain_socket,omitempty"`
	AllowDNSCapture        bool   `json:"allow_dns_capture,omitempty"`
	AllowDefaultCapture    bool   `json:"allow_default_capture,omitempty"`
	AllowSiteNAT           bool   `json:"allow_site_nat,omitempty"`
	AllowSiteRouting       bool   `json:"allow_site_routing,omitempty"`
	AllowKernelGuard       bool   `json:"allow_kernel_guard,omitempty"`
	ServiceUID             int    `json:"service_uid"`
	ServiceGID             int    `json:"service_gid"`
	Socket                 string `json:"socket"`
	StateDirectory         string `json:"state_directory"`
	ConfirmSeconds         int    `json:"confirm_seconds"`
}

func RunHelper(context.Context, HelperConfig) error {
	return errors.New("network helper requires Linux")
}
