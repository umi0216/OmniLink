package model

import "errors"

// AddressPool reserves authority-managed space. Disabling it stops new
// allocations; existing grants retain their own independently bounded lifetime.
type AddressPool struct {
	Schema        int         `json:"schema"`
	Ref           ResourceRef `json:"ref"`
	Name          string      `json:"name"`
	RoutingDomain string      `json:"routing_domain"`
	Prefixes      []string    `json:"prefixes"`
	Enabled       bool        `json:"enabled"`
}

func (p AddressPool) Validate() error {
	if p.Schema != 1 || p.Ref.Network == "" || p.Ref.ID == "" || p.Ref.Revision == "" || p.Name == "" || len(p.Name) > 100 || p.RoutingDomain == "" {
		return errors.New("invalid address pool")
	}
	set, err := ParseSourceSet(p.Prefixes)
	if err != nil {
		return err
	}
	// One prefix per family makes dual-stack allocation atomic and unambiguous.
	if len(set.Families()) != len(p.Prefixes) {
		return errors.New("one pool prefix per address family required")
	}
	return nil
}
