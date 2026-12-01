package app

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"

	"stunturn/internal/operations"
)

var ErrRole = errors.New("specify -role node, gateway, agent, client, tun or network-manager and -config PATH")
var namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type GatewayConfig struct {
	// Enable only after every authority replica and participating node supports
	// versioned execution plans. This is not a full resource-state migration.
	ResourceContracts     bool                  `json:"resource_contracts,omitempty"`
	PublicListen          string                `json:"public_listen"`
	IPListen              string                `json:"ip_listen,omitempty"`
	ControlListen         string                `json:"control_listen"`
	LeaseSeconds          int                   `json:"lease_seconds"`
	AdminToken            string                `json:"admin_token"`
	Nodes                 map[string]NodePolicy `json:"nodes"`
	ConsoleListen         string                `json:"console_listen"`
	StatePath             string                `json:"state_path"`
	Username              string                `json:"username,omitempty"`
	AccountPath           string                `json:"account_path,omitempty"`
	PasswordSalt          string                `json:"password_salt"`
	PasswordHash          string                `json:"password_hash"`
	PublicIP              string                `json:"public_ip"`
	CertificateHelper     string                `json:"certificate_helper"`
	DNSJobsPath           string                `json:"dns_jobs_path,omitempty"`
	EnrollmentCertificate string                `json:"enrollment_certificate,omitempty"`
	Connectivity          ConnectivityConfig    `json:"connectivity,omitempty"`
}
type NodePolicy struct {
	Token    string `json:"token"`
	AgentURL string `json:"agent_url"`
	reverse  bool
	name     string
}
type AgentConfig struct {
	Operations       OperationsConfig  `json:"operations,omitempty"`
	NodeID           string            `json:"node_id"`
	Listen           string            `json:"listen"`
	Token            string            `json:"token"`
	HeartbeatSeconds int               `json:"heartbeat_seconds"`
	Gateways         []GatewayEndpoint `json:"gateways"`
	NodeName         string            `json:"node_name,omitempty"`
}
type GatewayEndpoint struct {
	URL string `json:"url"`
}

func LoadConfig(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("config must contain exactly one JSON object")
	}
	return nil
}

func privateListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" || port == "0" {
		return errors.New("listen address must include an explicit private IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return errors.New("control and agent listeners must bind a private or loopback IP")
	}
	return nil
}

func parseTarget(raw string, privateOnly bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return nil, errors.New("target must be an HTTP(S) URL without credentials, query or fragment")
	}
	if privateOnly {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || (u.Path != "" && u.Path != "/") {
			return nil, errors.New("gateway and agent URLs must use a private HTTP IP without a base path; WireGuard supplies encryption")
		}
	}
	return u, nil
}

func (c GatewayConfig) Validate() error {
	if c.IPListen != "" {
		if err := privateListen(c.IPListen); err != nil {
			return err
		}
		host, _, _ := net.SplitHostPort(c.IPListen)
		if !net.ParseIP(host).IsLoopback() {
			return errors.New("IP ingress application listener must bind loopback behind Nginx")
		}
	}
	if err := privateListen(c.PublicListen); err != nil {
		return err
	}
	if err := privateListen(c.ControlListen); err != nil {
		return err
	}
	if err := privateListen(c.ConsoleListen); err != nil {
		return err
	}
	if c.StatePath == "" || len(c.PasswordSalt) < 16 || len(c.PasswordHash) != 64 || net.ParseIP(c.PublicIP) == nil {
		return errors.New("state_path, password hash/salt and public_ip are required")
	}
	if _, err := hex.DecodeString(c.PasswordHash); err != nil {
		return errors.New("password_hash must be hexadecimal")
	}
	for _, addr := range []string{c.PublicListen, c.ConsoleListen} {
		host, _, _ := net.SplitHostPort(addr)
		if !net.ParseIP(host).IsLoopback() {
			return errors.New("public proxy and console application listeners must bind loopback behind Nginx")
		}
	}
	if len(c.AdminToken) < 32 || c.LeaseSeconds < 5 || c.LeaseSeconds > 300 {
		return errors.New("gateway needs an admin token of at least 32 characters and lease_seconds between 5 and 300")
	}
	for id, n := range c.Nodes {
		if !namePattern.MatchString(id) || len(n.Token) < 32 {
			return errors.New("invalid node ID or short node token")
		}
		if _, err := parseTarget(n.AgentURL, true); err != nil {
			return err
		}
	}
	return nil
}

func (c AgentConfig) Validate() error {
	if err := privateListen(c.Listen); err != nil {
		return err
	}
	if !namePattern.MatchString(c.NodeID) || len(c.Token) < 32 || c.HeartbeatSeconds < 1 || c.HeartbeatSeconds > 60 || len(c.Gateways) == 0 {
		return errors.New("invalid agent identity, token, heartbeat or gateways")
	}
	for _, g := range c.Gateways {
		if _, err := parseTarget(g.URL, true); err != nil {
			return err
		}
	}
	if len(c.NodeName) > 100 {
		return errors.New("node_name too long")
	}
	return nil
}

type OperationsConfig = operations.Config
