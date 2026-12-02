package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"stunturn/internal/observability"

	"stunturn/internal/connectivity"
	"stunturn/internal/control"
	"stunturn/internal/httpx"
	"stunturn/internal/node"
)

// NodeConfig combines a persistent local node with optional coordination.
// Legacy role/config formats remain supported during migration.
type NodeConfig struct {
	RaftMemberID              string         `json:"raft_member_id,omitempty"`
	CoordinatorTLSCertificate string         `json:"coordinator_tls_certificate,omitempty"`
	CoordinatorTLSPrivateKey  string         `json:"coordinator_tls_private_key,omitempty"`
	Roles                     []string       `json:"roles,omitempty"`
	Plane                     *PlaneConfig   `json:"plane,omitempty"`
	CoordinatorTLSListen      string         `json:"coordinator_tls_listen,omitempty"`
	Cluster                   *ClusterConfig `json:"cluster,omitempty"`
	LocalConfig               string         `json:"local_config,omitempty"`
	CoordinatorConfig         string         `json:"coordinator_config,omitempty"`
	SchemaVersion             int            `json:"schema_version"`
	Local                     ClientConfig   `json:"local"`
	Coordinator               *GatewayConfig `json:"coordinator,omitempty"`
}
type NodeCapabilities struct {
	Ingress         bool `json:"ingress"`
	Services        bool `json:"services"`
	ApplicationExit bool `json:"application_exit"`
}

func (m *ClientManager) capabilities() NodeCapabilities {
	c := NodeCapabilities{Services: true, ApplicationExit: true, Ingress: true}
	if m.config.Capabilities != nil {
		c = *m.config.Capabilities
	}
	c.Services = c.Services && m.roles.Has("agent")
	c.ApplicationExit = c.ApplicationExit && m.roles.Has("agent")
	c.Ingress = c.Ingress && m.roles.Has("gateway") && m.roles.Has("agent")
	return c
}
func (m *ClientManager) serviceEnabled(s TCPService) bool {
	c := m.capabilities()
	if s.Kind == "frame" && !m.roles.Has("bridge") {
		return false
	}
	if (s.Kind == "network-exit" || s.Kind == "network") && !m.roles.Has("router") {
		return false
	}
	if s.Kind == "exit" || s.Kind == "network-exit" {
		return c.ApplicationExit
	}
	return c.Services
}
func (m *ClientManager) peerReport() peerReport {
	r := m.peering.report()
	r.Bindings = m.bindingReport()
	m.bindings.mu.Lock()
	routing := m.bindings.view != nil && m.bindings.view.Schema >= 12
	m.bindings.mu.Unlock()
	if routing {
		r.PacketRouting = &packetRoutingReport{Version: 1, Domains: []packetRoutingDomain{}}
		if m.roles.Has("router") {
			for _, n := range m.meshRuntimes() {
				c := n.config()
				if c.Enabled && c.Transit {
					r.PacketRouting.Domains = append(r.PacketRouting.Domains, packetRoutingDomain{c.Network, c.Ownership.RoutingDomain})
				}
			}
		}
	}
	r.Features = []string{"tcp-services-v1", "application-exit-v1", "node-ingress-v1", "network-exit-v1", executionFeature, accessFeature, resourceFeature, privateHTTPFeature}
	for _, protocol := range []string{"tcp", "http"} {
		_, capability, _ := connectivity.LegacyCapability(protocol)
		r.ExecutionCapabilities = append(r.ExecutionCapabilities, capability)
	}
	r.ExecutionCapabilities = append(r.ExecutionCapabilities, connectivity.DatagramCapability(), connectivity.DatagramPortCapability())
	r.ExecutionCapabilities = append(r.ExecutionCapabilities, connectivity.SSHCapabilities()...)
	r.ExecutionCapabilities = append(r.ExecutionCapabilities, connectivity.ShadowsocksCapabilities()...)
	_, packetCapability := connectivity.PacketCapability()
	r.ExecutionCapabilities = append(r.ExecutionCapabilities, packetCapability)
	r.ExecutionCapabilities = append(r.ExecutionCapabilities, connectivity.PacketTCPCapability())
	_, dual := connectivity.DualStackPacketCapability()
	r.ExecutionCapabilities = append(r.ExecutionCapabilities, dual, connectivity.DualStackTCPCapability())
	if m.config.NetworkSocket != "" {
		r.ExecutionCapabilities = append(r.ExecutionCapabilities, connectivity.NativePacketCapability(), connectivity.NativeWireGuardCapability(), connectivity.NativeQUICCapability())
	}
	if m.config.NetworkSocket != "" && m.roles.Has("bridge") {
		r.ExecutionCapabilities = append(r.ExecutionCapabilities, connectivity.FrameQUICCapability())
	}
	if m.ipsecAvailable.Load() {
		r.ExecutionCapabilities = append(r.ExecutionCapabilities, connectivity.NativeIPsecCapability())
	}
	// Older readers reject an entire capability containing an unknown feature.
	// Retain an explicit baseline advertisement during rolling upgrades. Plans
	// which request options still require the extended capability at both ends.
	var compatible []connectivity.ExecutionCapability
	for _, c := range r.ExecutionCapabilities {
		if slices.Contains(c.Features, connectivity.IPv6BoundedOptions) {
			base := c
			base.Features = slices.DeleteFunc(slices.Clone(c.Features), func(f string) bool {
				return f == connectivity.IPv6BoundedOptions || f == connectivity.AdaptiveDatagramMTU
			})
			compatible = append(compatible, base)
		}
		if slices.Contains(c.Features, connectivity.AdaptiveDatagramMTU) {
			mid := c
			mid.Features = slices.DeleteFunc(slices.Clone(c.Features), func(f string) bool { return f == connectivity.AdaptiveDatagramMTU })
			compatible = append(compatible, mid)
		}
		compatible = append(compatible, c)
	}
	r.ExecutionCapabilities = compatible
	filtered := []TCPService{}
	for _, s := range r.Services {
		if m.serviceEnabled(s) {
			filtered = append(filtered, s)
		}
	}
	nodeID := m.snapshot().NodeID
	m.peering.mu.Lock()
	for _, rule := range m.peering.rules {
		if rule.Enabled && rule.Consumer == nodeID && (rule.Protocol == "" || rule.Protocol == "tcp") {
			r.IngressPeers = append(r.IngressPeers, rule)
		}
	}
	m.peering.mu.Unlock()
	r.Services = filtered
	return r
}
func hasFeature(r peerReport, f string) bool {
	for _, v := range r.Features {
		if v == f {
			return true
		}
	}
	return false
}
func RunNode(ctx context.Context, c NodeConfig) error {
	if c.SchemaVersion != 1 && c.SchemaVersion != 2 {
		return errors.New("unsupported node schema_version; expected 1 or 2")
	}
	if c.Plane != nil && c.SchemaVersion != 2 {
		return errors.New("plane configuration requires schema_version 2")
	}
	if c.LocalConfig != "" {
		if c.Local.StatePath != "" {
			return errors.New("local and local_config are exclusive")
		}
		if err := LoadConfig(c.LocalConfig, &c.Local); err != nil {
			return err
		}
	}
	if c.CoordinatorConfig != "" {
		if c.Coordinator != nil {
			return errors.New("coordinator and coordinator_config are exclusive")
		}
		c.Coordinator = &GatewayConfig{}
		if err := LoadConfig(c.CoordinatorConfig, c.Coordinator); err != nil {
			return err
		}
	}

	memberID, err := resolveRaftMemberID(&c)
	if err != nil {
		return err
	}
	var roles node.Roles
	if c.Roles != nil {
		if c.SchemaVersion != 2 {
			return errors.New("explicit roles require schema_version 2")
		}
		var err error
		roles, err = node.Parse(c.Roles)
		if err != nil {
			return err
		}
		if c.Cluster != nil && !roles.Has("controller") {
			return errors.New("Raft membership requires controller role")
		}
		if (roles.Has("coordinator") || (roles.Has("gateway") && !roles.Has("agent")) || roles.Has("relay")) && c.Coordinator == nil {
			return errors.New("network entry roles require coordinator configuration")
		}
		if c.Coordinator != nil && !roles.Has("gateway") {
			if c.Coordinator.PublicListen == "" {
				c.Coordinator.PublicListen = "127.0.0.1:0"
			}
			if c.Coordinator.PublicIP == "" {
				c.Coordinator.PublicIP = "127.0.0.1"
			}
		}
	}
	if c.Coordinator != nil {
		if err := c.Coordinator.Validate(); err != nil {
			return err
		}
		if c.Coordinator.StatePath == c.Local.StatePath {
			return errors.New("node and coordinator require distinct state paths")
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	m, err := NewClientManager(c.Local)
	if err != nil {
		return err
	}
	if err := observability.Local.Open(filepath.Join(filepath.Dir(c.Local.StatePath), "logs")); err != nil {
		slog.Warn("local log persistence unavailable", "error", err)
	}
	m.roles = roles
	m.raftMemberID = memberID
	var g *Gateway
	if c.Coordinator != nil {
		g, err = NewGateway(*c.Coordinator)
		if err != nil {
			return err
		}
		// Explicitly shared account files use one lock and session store. Legacy
		// installations retain their separate listener credentials.
		if c.Local.AccountPath != "" && c.Local.AccountPath == c.Coordinator.AccountPath {
			g.auth = m.auth
		}
		g.local = m
		m.gateway = g
		m.panelListen = c.CoordinatorTLSListen
		m.certificateCatalog = func() []Certificate { return g.store.snapshot().Certificates }
		if m.config.CertificateHelper == "" {
			m.config.CertificateHelper = g.config.CertificateHelper
		}
		g.roles = roles
	}
	var store *StateStore
	if g != nil {
		store = g.store
	} else if c.Cluster != nil {
		store, err = openStore(filepath.Join(c.Cluster.Directory, "replica.json"))
	} else if c.Plane != nil || (roles != nil && roles.Has("controller")) {
		store, err = openStore(c.Local.StatePath + ".authority.json")
	}
	if err != nil {
		return err
	}
	if c.Cluster != nil {
		if c.SchemaVersion == 2 {
			if err := store.splitExecution(); err != nil {
				return err
			}
		}
		clusterConfig := *c.Cluster
		if c.SchemaVersion == 2 && clusterConfig.LeaderPreference == nil {
			clusterConfig.LeaderPreference = []string{}
		}
		cluster, err := newNodeCluster(ctx, clusterConfig, ed25519.PrivateKey(m.identity.IdentityKey), store)
		if err != nil {
			return err
		}
		defer cluster.Close()
		m.cluster = cluster
		if g != nil {
			g.cluster = cluster
		}
	}
	if store != nil && (c.Cluster != nil || c.Plane != nil || c.SchemaVersion == 2) {
		pc := PlaneConfig{Mode: "local"}
		if c.Plane != nil {
			pc = *c.Plane
		}
		if pc.Mode == "" {
			pc.Mode = "local"
		}
		if c.Cluster == nil && roles != nil && !roles.Has("controller") {
			if c.Plane != nil && c.Plane.Mode == "local" {
				return errors.New("local authority requires controller role")
			}
			pc.Mode = "remote"
		}
		if c.Cluster != nil {
			if c.Plane != nil && ((c.Plane.Mode != "" && c.Plane.Mode != "raft") || (c.Plane.ID != "" && c.Plane.ID != c.Cluster.ID) || (c.Plane.Network != "" && c.Plane.Network != c.Cluster.Network)) {
				return errors.New("plane identity or mode conflicts with Raft configuration")
			}
			pc.ID = c.Cluster.ID
			pc.Network = c.Cluster.Network
			pc.Mode = "raft"
			if len(pc.Peers) == 0 {
				for _, peer := range c.Cluster.Peers {
					roles := []string{"controller"}
					if peer.ControlURL != "" {
						roles = append(roles, "coordinator", "gateway", "relay")
					}
					pc.Peers = append(pc.Peers, control.Peer{ID: peer.ID, URL: peer.URL, Pin: peer.Pin, PublicKey: peer.PublicKey, Roles: roles, DiscoverURL: peer.ControlURL, DiscoverPin: peer.ControlPin})
				}
			}
		} else if pc.Mode == "local" && pc.Network == "" {
			sum := sha256.Sum256(m.identity.IdentityKey[32:])
			pc.Network = hex.EncodeToString(sum[:])
			if pc.ID == "" {
				pc.ID = "node-" + pc.Network[:16]
			}
		}
		p, e := newNodePlane(pc, ed25519.PrivateKey(m.identity.IdentityKey), store, m.cluster, g, c.SchemaVersion == 2)
		if e != nil {
			return e
		}
		m.plane = p
		if g != nil {
			g.plane = p
		}
		go p.run(ctx)
	}
	if m.cluster != nil {
		go m.cluster.Run(ctx, func() {
			if c.SchemaVersion == 1 && g != nil {
				g.closeReverse()
			}
		})
	}
	count := 1
	if g != nil {
		count++
	}
	if c.CoordinatorTLSListen != "" {
		if g == nil {
			return errors.New("TLS coordinator requires coordinator config")
		}
		count++
	}
	result := make(chan error, count)
	go func() { result <- m.run(ctx) }()
	if g != nil {
		go func() { result <- g.run(ctx) }()
	}
	if c.CoordinatorTLSListen != "" {
		go func() {
			certPath, keyPath := c.Local.Certificate, c.Local.PrivateKey
			if c.CoordinatorTLSCertificate != "" || c.CoordinatorTLSPrivateKey != "" {
				certPath, keyPath = c.CoordinatorTLSCertificate, c.CoordinatorTLSPrivateKey
			}
			cert, e := tls.LoadX509KeyPair(certPath, keyPath)
			if e != nil {
				result <- e
				return
			}
			l, e := net.Listen("tcp", c.CoordinatorTLSListen)
			if e != nil {
				result <- e
				return
			}
			listener := tls.NewListener(l, m.panelTLS(cert))
			srv := httpx.Server(c.CoordinatorTLSListen, m.panelGuard(g.ConsoleHandler()))
			stop := context.AfterFunc(ctx, func() { srv.Close(); listener.Close() })
			defer stop()
			e = srv.Serve(listener)
			if errors.Is(e, http.ErrServerClosed) || ctx.Err() != nil {
				e = nil
			}
			result <- e
		}()
	}
	err = <-result
	cancel()
	for i := 1; i < count; i++ {
		if other := <-result; err == nil {
			err = other
		}
	}
	return err
}
