// Package netdomain executes typed Network Manager intents inside owned Linux
// network namespaces. It supplies no shell RPC or authority of its own.
package netdomain

import (
	"errors"
	"net/netip"
	"stunturn/internal/platform/netns"
	"stunturn/internal/platform/network"
	"time"
)

const ScopeHeader = "X-OmniLink-Network-Scope"
const GenerationHeader = "X-OmniLink-Network-Generation"

type WorkerConfig struct {
	Reference      netns.Ref `json:"reference"`
	StateDirectory string    `json:"state_directory"`
	ConfirmSeconds int       `json:"confirm_seconds"`
}

type ManagerConfig struct {
	Socket         string `json:"socket"`
	StateDirectory string `json:"state_directory"`
	ConfirmSeconds int    `json:"confirm_seconds"`
}

func Owner(ref netns.Ref) (network.Owner, error) {
	if err := ref.Validate(); err != nil {
		return network.Owner{}, err
	}
	if len(ref.Scope.Domain) > 123 {
		return network.Owner{}, errors.New("Mesh domain identifier too long")
	}
	return network.Owner{Network: ref.Scope.Network, Node: ref.Scope.Node, Binding: "mesh-" + ref.Scope.Domain}, nil
}

type AttachRequest struct {
	network.TransactionRef
	Interface string `json:"interface"`
}
type AttachState struct {
	Accepted bool   `json:"accepted"`
	Error    string `json:"error,omitempty"`
}
type DNSUpdate struct {
	network.TransactionRef
	Address string                  `json:"address"`
	Until   time.Time               `json:"until"`
	Names   map[string][]netip.Addr `json:"names"`
}
