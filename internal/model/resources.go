package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

// Payload describes data semantics, not a protocol or an operating-system device.
type Payload string

const (
	Stream   Payload = "stream"
	Datagram Payload = "datagram"
	Packet   Payload = "packet"
	Frame    Payload = "frame"
)

type ResourceRef struct {
	Network  string `json:"network"`
	ID       string `json:"id"`
	Revision string `json:"revision"`
}
type PortSet struct {
	All    bool     `json:"all"`
	Values []uint16 `json:"values,omitempty"`
}

func (p PortSet) Allows(port uint16) bool {
	if port == 0 || (p.All && len(p.Values) > 0) {
		return false
	}
	if p.All {
		return true
	}
	for _, v := range p.Values {
		if v == port {
			return true
		}
	}
	return false
}

type ExitPolicy struct {
	Networks   []string `json:"networks"`
	Families   []string `json:"families"`
	Hosts      []string `json:"hosts"`
	Ports      PortSet  `json:"ports"`
	PublicOnly bool     `json:"public_only"`
}
type PortSpec struct {
	Protocol string `json:"protocol,omitempty"`
	Target   string `json:"target"`
}

// The envelope is shared by all service types. Type-specific policy is not
// inferred from the consumer's access mode. Unsupported specs fail closed.
type ServiceDefinition struct {
	HTTP    *PrivateHTTP   `json:"private_http,omitempty"`
	Frame   *FramePolicy   `json:"frame_service,omitempty"`
	Network *NetworkPolicy `json:"network_service,omitempty"`
	Schema  int            `json:"schema"`
	Ref     ResourceRef    `json:"ref"`
	Owner   string         `json:"owner"`
	Kind    string         `json:"kind"`
	Name    string         `json:"name"`
	Enabled bool           `json:"enabled"`
	Port    *PortSpec      `json:"port,omitempty"`
	Exit    *ExitPolicy    `json:"egress,omitempty"`
}
type ResourceLimits struct {
	Sessions  int             `json:"sessions"`
	ByPayload map[Payload]int `json:"by_payload,omitempty"`
}
type AccessGrant struct {
	PacketPaths  [][]string           `json:"packet_paths,omitempty"`
	Audience     string               `json:"audience,omitempty"`
	FrameSources *FrameAuthorization  `json:"frame_sources,omitempty"`
	Sources      *SourceAuthorization `json:"sources,omitempty"`
	Scope        *FlowScope           `json:"scope,omitempty"`
	Schema       int                  `json:"schema"`
	Ref          ResourceRef          `json:"ref"`
	Service      ResourceRef          `json:"service"`
	Provider     string               `json:"provider"`
	Consumer     string               `json:"consumer"`
	Enabled      bool                 `json:"enabled"`
	Limits       ResourceLimits       `json:"limits"`
	// Legacy imports are read-only projections until authoritative migration.
	Provenance string `json:"provenance,omitempty"`
}
type FlowScope struct {
	Networks     []string `json:"networks"`
	Families     []string `json:"families"`
	DomainTarget bool     `json:"domain_target"`
}
type AccessSpec struct {
	PacketRoute    string     `json:"packet_route,omitempty"`
	PacketFeatures []string   `json:"packet_features,omitempty"`
	DNS            *DNSAccess `json:"dns,omitempty"`
	Networks       []string   `json:"networks,omitempty"`
	Families       []string   `json:"families,omitempty"`
	Adapters       []string   `json:"adapters,omitempty"`
	Mode           string     `json:"mode"`
	Protocol       string     `json:"protocol,omitempty"`
	Listen         string     `json:"listen,omitempty"`
	NetworkPlan    string     `json:"network_plan,omitempty"`
}
type AccessBinding struct {
	Name       string      `json:"name,omitempty"`
	Schema     int         `json:"schema"`
	Ref        ResourceRef `json:"ref"`
	Grant      ResourceRef `json:"grant"`
	Consumer   string      `json:"consumer"`
	Access     AccessSpec  `json:"access"`
	Profile    string      `json:"profile"`
	PathPolicy string      `json:"path_policy"`
	Enabled    bool        `json:"enabled"`
}

func Digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// NormalizeLegacyService preserves the legacy policy. It does not publish a
// resource, merge IDs, grant access, or start a listener/route.
func NormalizeLegacyService(network, owner string, s Service) (ServiceDefinition, error) {
	d := ServiceDefinition{Schema: 1, Ref: ResourceRef{Network: network, ID: s.ID, Revision: Digest(s)}, Owner: owner, Name: s.Name, Enabled: s.Enabled}
	if len(s.Families) > 0 {
		if s.Kind != "exit" && s.Kind != "network-exit" {
			return d, errors.New("families require an exit service")
		}
		if len(s.Families) > 2 {
			return d, errors.New("invalid service address families")
		}
		seen := map[string]bool{}
		for _, f := range s.Families {
			if f != "ipv4" && f != "ipv6" || seen[f] {
				return d, errors.New("invalid service address families")
			}
			seen[f] = true
		}
	}
	if s.Kind != "frame" && s.Frame != nil {
		return d, errors.New("unexpected frame policy")
	}
	if s.Kind != "network" && s.Network != nil {
		return d, errors.New("unexpected network policy")
	}
	if s.Kind != "private-http" && s.HTTP != nil {
		return d, errors.New("unexpected HTTP policy")
	}
	if s.Protocol != "" && (s.Protocol != "udp" || s.Kind != "tcp") {
		return d, errors.New("protocol override requires an explicit UDP port service")
	}
	switch s.Kind {
	case "private-http":
		if s.HTTP == nil || s.Target != PrivateHTTPTarget(s.ID) || len(s.Hosts) > 0 || len(s.Ports) > 0 || s.Name == "" || len(s.Name) > 100 || len(s.ID) > 64 {
			return d, errors.New("invalid private HTTP service")
		}
		if e := s.HTTP.Validate(); e != nil {
			return d, e
		}
		d.Kind = "private-http"
		d.HTTP = s.HTTP
	case "frame":
		if s.Frame == nil || s.Network != nil || s.Target != "" || len(s.Hosts) > 0 || len(s.Ports) > 0 || len(s.Families) > 0 || s.Name == "" || len(s.Name) > 100 || len(s.ID) > 64 {
			return d, errors.New("invalid frame service")
		}
		if e := s.Frame.Validate(); e != nil {
			return d, e
		}
		d.Kind = "frame"
		d.Frame = s.Frame
	case "network":
		if s.Network == nil || s.Target != "" || len(s.Hosts) > 0 || len(s.Ports) > 0 || s.Name == "" || len(s.Name) > 100 || len(s.ID) > 64 {
			return d, errors.New("invalid network service")
		}
		if err := s.Network.Validate(); err != nil {
			return d, err
		}
		d.Kind = "network"
		d.Network = s.Network
	case "", "tcp":
		if s.Target == "" || len(s.Hosts) > 0 || len(s.Ports) > 0 {
			return d, errors.New("invalid port service")
		}
		d.Kind = "port"
		d.Port = &PortSpec{Target: s.Target, Protocol: s.Protocol}
	case "exit", "network-exit":
		if s.Target != "" || len(s.Hosts) == 0 {
			return d, errors.New("invalid exit service")
		}
		d.Kind = "egress"
		p := &ExitPolicy{Networks: []string{"tcp"}, Families: []string{"ipv4", "ipv6"}, Hosts: append([]string(nil), s.Hosts...), Ports: PortSet{Values: append([]uint16(nil), s.Ports...)}, PublicOnly: true}
		if s.Kind == "network-exit" {
			if len(s.Hosts) != 1 || s.Hosts[0] != "*" {
				return d, errors.New("legacy packet exit requires public wildcard")
			}
			p.Networks = []string{"tcp", "udp"}
			p.Families = []string{"ipv4"}
			p.Ports.All = len(s.Ports) == 0
		} else if len(s.Ports) == 0 {
			return d, errors.New("legacy TCP exit requires explicit ports")
		}
		for _, port := range s.Ports {
			if port == 0 {
				return d, errors.New("invalid exit port")
			}
		}
		if len(s.Families) > 0 {
			p.Families = append([]string(nil), s.Families...)
			slices.Sort(p.Families)
		}
		d.Exit = p
	default:
		return d, errors.New("unsupported service kind")
	}
	return d, nil
}
func LegacyAccess(protocol, listen string) (AccessSpec, error) {
	switch protocol {
	case "", "tcp":
		return AccessSpec{Mode: "port", Protocol: "tcp", Listen: listen}, nil
	case "http", "socks5":
		return AccessSpec{Mode: "proxy", Protocol: protocol, Listen: listen}, nil
	case "ip":
		// A packet listener is not proof that a TUN exists or routes were installed.
		return AccessSpec{Mode: "packet-listener", Protocol: "legacy-ipv4", Listen: listen}, nil
	default:
		return AccessSpec{}, errors.New("unsupported access protocol")
	}
}
func ValidateResourceLinks(s ServiceDefinition, g AccessGrant, b AccessBinding) error {
	if s.Schema != 1 || (g.Schema != 1 && g.Schema != 2 && g.Schema != 3) || b.Schema != 1 || s.Ref.Network == "" || s.Ref.ID == "" || s.Ref.Revision == "" || s.Owner == "" || g.Ref.ID == "" || g.Ref.Revision == "" || b.Ref.ID == "" || b.Ref.Revision == "" {
		return errors.New("incomplete resource identity")
	}
	if g.Service != s.Ref || b.Grant != g.Ref || g.Ref.Network != s.Ref.Network || b.Ref.Network != s.Ref.Network || g.Provider != s.Owner || g.Consumer == "" || b.Consumer != g.Consumer {
		return errors.New("resource identity or revision mismatch")
	}
	if !s.Enabled || !g.Enabled || !b.Enabled {
		return errors.New("resource disabled")
	}
	return nil
}
