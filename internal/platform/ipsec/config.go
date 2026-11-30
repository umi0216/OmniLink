package ipsec

import (
	"fmt"
	"strings"
)

// Configurations are created in the worker's private tmpfs and bind-mounted on
// distribution-standard paths, retaining the system's strongSwan confinement.
func daemonConfig() string {
	return `charon {
 filelog {
  stderr {
   default = 1
   flush_line = yes
  }
 }
 install_routes = no
 threads = 16
 fragment_size = 1200
 retransmit_timeout = 1
 retransmit_tries = 4
 load = random nonce aes sha2 sha1 hmac kdf gmp openssl pubkey x509 pem kernel-netlink socket-default vici
 plugins {
  socket-default {
   set_source = yes
  }
  vici {
   socket = unix:///run/charon.vici
  }
 }
}
swanctl {
 load = random nonce aes sha2 sha1 hmac kdf gmp openssl pubkey x509 pem
}
`
}
func connectionConfig(s Spec) (string, error) {
	if e := s.Validate(); e != nil {
		return "", e
	}
	return fmt.Sprintf(`connections {
 peer {
  version = 2
  local_addrs = 127.0.0.1
  remote_addrs = 127.0.0.2
  local_port = 4500
  remote_port = 14500
  proposals = aes256gcm16-prfsha256-ecp256
  encap = yes
  mobike = no
  fragmentation = yes
  reauth_time = 0
  rekey_time = 3600s
  local {
   auth = psk
   id = peer-%s
  }
  remote {
   auth = psk
   id = peer-%s
  }
  children {
   packets {
    local_ts = %s
    remote_ts = %s
    esp_proposals = aes256gcm16-ecp256
    if_id_in = 42
    if_id_out = 42
    start_action = none
    rekey_time = 1800s
   }
  }
 }
}
secrets {
 ike-peer {
  id-a = peer-%s
  id-b = peer-%s
  secret = 0x%s
 }
}
`, s.LocalID, s.RemoteID, strings.Join(s.LocalPrefixes, ","), strings.Join(s.RemotePrefixes, ","), s.LocalID, s.RemoteID, s.Secret), nil
}
