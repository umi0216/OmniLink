package app

import (
	"errors"
	"net"
	"strconv"

	"stunturn/internal/model"
	"stunturn/internal/platform/network"
)

func validateDNSBindingRequest(r network.Request, b model.AccessBinding) error {
	if b.Access.Mode != "dns" || b.Access.DNS == nil || !b.Enabled {
		return errors.New("需要已启用的 DNS 接入")
	}
	if err := network.ValidateDNSRequest(r, -1); err != nil {
		return err
	}
	s, err := network.DecodeDNS(r.Resources[0])
	if err != nil {
		return err
	}
	_, text, err := net.SplitHostPort(b.Access.Listen)
	port, parseErr := strconv.Atoi(text)
	if err != nil || parseErr != nil || port != int(s.Port) {
		return errors.New("DNS 接管端口与本机接入不一致")
	}
	return nil
}
