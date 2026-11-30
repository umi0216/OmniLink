package connectivity

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
)

// ICEConfig is short-lived signaling material. Passwords must not be logged or
// returned in public state APIs. The TURN REST shared secret never leaves server.
type ICEConfig struct {
	URLs            []string `json:"urls"`
	Username        string   `json:"username"`
	Credential      string   `json:"credential"`
	Mode            string   `json:"mode"`
	PortMin         uint16   `json:"-"`
	PortMax         uint16   `json:"-"`
	Interface       string   `json:"-"`
	IncludeLoopback bool     `json:"-"`
}
type Description struct {
	ProtocolKey    string   `json:"protocol_key,omitempty"`
	BulkPathHealth bool     `json:"path_bulk_health_v1,omitempty"`
	PathHealth     bool     `json:"path_health_v1,omitempty"`
	ExecutionPlan  string   `json:"execution_plan,omitempty"`
	Ufrag          string   `json:"ufrag"`
	Password       string   `json:"password"`
	Candidates     []string `json:"candidates"`
	PublicKey      string   `json:"public_key"`
}

func NewICE(c ICEConfig) (*ice.Agent, error) {
	if !ValidMode(c.Mode) || c.Mode == "https" {
		return nil, errors.New("invalid ICE mode")
	}
	urls := []*stun.URI{}
	for _, raw := range c.URLs {
		u, err := stun.ParseURI(raw)
		if err != nil {
			return nil, err
		}
		isTurn := u.Scheme == stun.SchemeTypeTURN || u.Scheme == stun.SchemeTypeTURNS
		if c.Mode == "direct" && isTurn {
			continue
		}
		if strings.HasPrefix(c.Mode, "turn-") {
			if !isTurn {
				continue
			}
			match := (c.Mode == "turn-udp" && u.Scheme == stun.SchemeTypeTURN && u.Proto == stun.ProtoTypeUDP) ||
				(c.Mode == "turn-tcp" && u.Scheme == stun.SchemeTypeTURN && u.Proto == stun.ProtoTypeTCP) ||
				(c.Mode == "turn-tls" && u.Scheme == stun.SchemeTypeTURNS && u.Proto == stun.ProtoTypeTCP)
			if !match {
				continue
			}
		}
		if isTurn {
			u.Username, u.Password = c.Username, c.Credential
		}
		urls = append(urls, u)
	}
	types := []ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypeServerReflexive, ice.CandidateTypeRelay}
	if c.Mode == "direct" {
		types = types[:2]
	}
	if strings.HasPrefix(c.Mode, "turn-") {
		if len(urls) == 0 {
			return nil, errors.New("requested TURN transport is not configured")
		}
		types = []ice.CandidateType{ice.CandidateTypeRelay}
	}
	disconnected, failed, gather := 4*time.Second, 8*time.Second, 5*time.Second
	cfg := &ice.AgentConfig{Urls: urls, NetworkTypes: []ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6},
		CandidateTypes: types, MulticastDNSMode: ice.MulticastDNSModeDisabled, PortMin: c.PortMin, PortMax: c.PortMax,
		DisconnectedTimeout: &disconnected, FailedTimeout: &failed, STUNGatherTimeout: &gather, IncludeLoopback: c.IncludeLoopback}
	// Never bootstrap an underlying connection through OmniLink's own overlay.
	// Managed interfaces have the reserved ol- prefix, including Mesh TUNs.
	cfg.InterfaceFilter = func(name string) bool { return iceInterfaceAllowed(c.Interface, name) }
	n, err := newICENet()
	if err != nil {
		return nil, err
	}
	cfg.Net = n
	return ice.NewAgent(cfg)
}

func Gather(ctx context.Context, a *ice.Agent, publicKey string) (Description, error) {
	d := Description{PublicKey: publicKey}
	var err error
	d.Ufrag, d.Password, err = a.GetLocalUserCredentials()
	if err != nil {
		return d, err
	}
	done := make(chan struct{})
	if err = a.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			close(done)
		}
	}); err != nil {
		return d, err
	}
	if err = a.GatherCandidates(); err != nil {
		return d, err
	}
	select {
	case <-done:
	case <-ctx.Done():
		return d, ctx.Err()
	}
	cs, err := a.GetLocalCandidates()
	if err != nil {
		return d, err
	}
	for _, c := range cs {
		d.Candidates = append(d.Candidates, c.Marshal())
	}
	if len(d.Candidates) == 0 {
		return d, errors.New("no usable ICE candidates")
	}
	return d, nil
}

func AddRemote(a *ice.Agent, d Description) error {
	if len(d.Candidates) > 64 || len(d.Candidates) == 0 || len(d.Ufrag) < 4 || len(d.Ufrag) > 256 || len(d.Password) < 16 || len(d.Password) > 256 {
		return errors.New("invalid ICE description")
	}
	for _, raw := range d.Candidates {
		if len(raw) > 2048 {
			return errors.New("ICE candidate too large")
		}
		c, err := ice.UnmarshalCandidate(raw)
		if err != nil {
			return err
		}
		if err = a.AddRemoteCandidate(c); err != nil {
			return err
		}
	}
	return nil
}

func Observe(a *ice.Agent, c *ice.Conn, id string, since time.Time) Path {
	p := Path{ID: id, Carrier: "ICE", Security: "WireGuard", Kind: "direct", ConnectedAt: since, BytesSent: c.BytesSent(), BytesReceived: c.BytesReceived()}
	if pair, err := a.GetSelectedCandidatePair(); err == nil && pair != nil {
		p.LocalCandidate = pair.Local.Type().String()
		p.Network = pair.Local.NetworkType().String()
		p.RemoteCandidate = pair.Remote.Type().String()
		if pair.Local.Type() == ice.CandidateTypeRelay || pair.Remote.Type() == ice.CandidateTypeRelay {
			p.Kind = "relay"
		}
		if relay, ok := pair.Local.(*ice.CandidateRelay); ok {
			p.RelayProtocol = relay.RelayProtocol()
		}
	}
	return p
}

func iceInterfaceAllowed(selected, name string) bool {
	return !strings.HasPrefix(name, "ol-") && (selected == "" || name == selected)
}
