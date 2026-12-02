// Package connectivity contains typed, composable connections. It owns no
// enrollment store or UI and never changes host routes or firewall policy.
package connectivity

import (
	"stunturn/internal/model"
	"stunturn/internal/transport/mtu"
	"time"
)

type Payload = model.Payload

const (
	Stream   = model.Stream
	Datagram = model.Datagram
	Packet   = model.Packet
	Frame    = model.Frame
)

// Path describes observed state, not merely the configured preference.
type Path struct {
	MTU             *mtu.Status `json:"mtu,omitempty"`
	ID              string      `json:"id"`
	Carrier         string      `json:"carrier"`
	Security        string      `json:"security"`
	Kind            string      `json:"kind"`
	Network         string      `json:"network,omitempty"`
	LocalCandidate  string      `json:"local_candidate,omitempty"`
	RemoteCandidate string      `json:"remote_candidate,omitempty"`
	RelayProtocol   string      `json:"relay_protocol,omitempty"`
	ConnectedAt     time.Time   `json:"connected_at"`
	BytesSent       uint64      `json:"bytes_sent"`
	BytesReceived   uint64      `json:"bytes_received"`
}

func ValidMode(mode string) bool {
	switch mode {
	case "auto", "https", "direct", "turn-udp", "turn-tcp", "turn-tls":
		return true
	}
	return false
}
