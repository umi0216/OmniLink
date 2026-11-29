// Package node defines deployment capabilities independently of network
// location, endpoint addresses, and consensus runtime state.
package node

import "fmt"

type Roles map[string]bool

func Parse(values []string) (Roles, error) {
	r := Roles{}
	for _, v := range values {
		switch v {
		case "controller", "coordinator", "gateway", "relay", "router", "agent":
		case "bridge":
			return nil, fmt.Errorf("bridge is reserved and not implemented")
		default:
			return nil, fmt.Errorf("unknown node role %q", v)
		}
		if r[v] {
			return nil, fmt.Errorf("duplicate node role %q", v)
		}
		r[v] = true
	}
	if len(r) == 0 {
		return nil, fmt.Errorf("at least one node role is required")
	}
	return r, nil
}

// Nil is the schema-v1 compatibility runtime.
func (r Roles) Has(role string) bool { return r == nil || r[role] }
