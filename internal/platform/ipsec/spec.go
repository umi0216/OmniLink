// Package ipsec owns isolated IPsec execution resources for Network Manager.
// It never installs host routes, XFRM policies, firewall rules or a global daemon.
package ipsec

import (
	"encoding/hex"
	"errors"
	"strings"
	"stunturn/internal/model"
	"time"
)

const MaxLease = 15 * time.Second
const MaxSessions = 8
const MaxDatagram = 2048
const MTU = 1280

// Spec is ephemeral private IPC. Secret MUST NOT enter the resource ledger,
// logs, public APIs or a persisted system configuration.
type Spec struct {
	LocalID        string   `json:"local_id"`
	RemoteID       string   `json:"remote_id"`
	Secret         string   `json:"secret"`
	Initiator      bool     `json:"initiator"`
	LocalPrefixes  []string `json:"local_prefixes"`
	RemotePrefixes []string `json:"remote_prefixes"`
}

func (s Spec) Validate() error {
	for _, v := range []string{s.LocalID, s.RemoteID, s.Secret} {
		if len(v) != 64 || strings.ToLower(v) != v {
			return errors.New("invalid ephemeral IPsec identity")
		}
		if _, e := hex.DecodeString(v); e != nil {
			return errors.New("invalid ephemeral IPsec identity")
		}
	}
	if s.LocalID == s.RemoteID || len(s.LocalPrefixes) > 32 || len(s.RemotePrefixes) > 32 {
		return errors.New("invalid IPsec scope")
	}
	a, e := model.ParseSourceSet(s.LocalPrefixes)
	if e != nil {
		return e
	}
	b, e := model.ParseSourceSet(s.RemotePrefixes)
	if e != nil {
		return e
	}
	if a.Overlaps(b) {
		return errors.New("IPsec address ownership overlaps")
	}
	return nil
}
