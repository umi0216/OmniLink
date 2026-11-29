package model

import (
	"net"
	"regexp"
)

var domainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidDomain(domain string) bool {
	return len(domain) <= 253 && domainPattern.MatchString(domain) && net.ParseIP(domain) == nil
}
