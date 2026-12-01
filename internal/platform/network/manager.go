// Package network owns transactional system network changes. Protocol modules
// submit typed plans; they do not receive an operating-system command executor.
package network

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

type Kind string

const (
	TUN        Kind = "tun"
	TAP        Kind = "tap"
	Route      Kind = "route"
	Rule       Kind = "rule"
	Firewall   Kind = "firewall"
	DNS        Kind = "dns"
	NAT        Kind = "nat"
	Forwarding Kind = "forwarding"
)

type Owner struct {
	Network string `json:"network"`
	Node    string `json:"node"`
	Binding string `json:"binding"`
}
type Capability struct {
	Kind      Kind   `json:"kind"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// Spec is a versioned resource spec to validate by a platform manager, never a
// shell command. A plan is not approval and cannot change resources by itself.
type Resource struct {
	Kind Kind            `json:"kind"`
	ID   string          `json:"id"`
	Spec json.RawMessage `json:"spec"`
}
type Request struct {
	Selection   *SelectionSpec `json:"selection,omitempty"`
	Capture     *CaptureSpec   `json:"capture,omitempty"`
	Mesh        bool           `json:"mesh,omitempty"`
	KernelGuard bool           `json:"kernel_guard,omitempty"`
	Owner       Owner          `json:"owner"`
	Revision    string         `json:"revision"`
	Resources   []Resource     `json:"resources"`
}
type Plan struct {
	Request      Request   `json:"request"`
	ID           string    `json:"id"`
	BaseRevision string    `json:"base_revision"`
	Required     []Kind    `json:"required"`
	ExpiresAt    time.Time `json:"expires_at"`
}
type Status struct {
	Selection       *SelectionSpec     `json:"selection,omitempty"`
	Selected        []AddressSelection `json:"selected,omitempty"`
	Owner           Owner              `json:"owner"`
	AppliedRevision string             `json:"applied_revision"`
	Owned           []Resource         `json:"owned"`
	Error           string             `json:"error,omitempty"`
	Phase           string             `json:"phase"`
	Transaction     string             `json:"transaction,omitempty"`
	ConfirmBefore   *time.Time         `json:"confirm_before,omitempty"`
}

// Implementations must persist an ownership/recovery journal before applying,
// reject stale plans and resource conflicts, and restore only their own changes.
// Firewall/NAT writes remain disabled unless the deployment explicitly allows them.
type Manager interface {
	Capabilities(context.Context) []Capability
	Plan(context.Context, Request) (Plan, error)
	Apply(context.Context, Plan) (Status, error)
	Status(context.Context, Owner) (Status, error)
	Recover(context.Context, Owner, string) (Status, error)
	Confirm(context.Context, Owner, string) (Status, error)
}

func ValidateRequest(r Request) error {
	if r.Owner.Network == "" || r.Owner.Node == "" || r.Owner.Binding == "" || r.Revision == "" || len(r.Resources) == 0 || len(r.Resources) > 256 || len(r.Owner.Network) > 128 || len(r.Owner.Node) > 128 || len(r.Owner.Binding) > 128 || len(r.Revision) > 128 {
		return errors.New("incomplete network resource ownership")
	}
	seen := map[string]bool{}
	for _, v := range r.Resources {
		switch v.Kind {
		case TUN, TAP, Route, Rule, Firewall, DNS, NAT, Forwarding, HostNetwork:
		default:
			return errors.New("unknown network resource")
		}
		key := string(v.Kind) + ":" + v.ID
		if v.ID == "" || len(v.ID) > 128 || seen[key] || len(v.Spec) > 65536 || !json.Valid(v.Spec) {
			return errors.New("invalid or duplicate network resource")
		}
		seen[key] = true
	}
	return nil
}
