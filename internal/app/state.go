package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"stunturn/internal/control"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

type Backend struct {
	NodeID string `json:"node_id"`
	Target string `json:"target"`
	Weight int    `json:"weight"`
}
type ProxyRule struct {
	ManagedTLS       bool      `json:"managed_tls,omitempty"`
	CertificateAsset string    `json:"certificate_asset,omitempty"`
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Domains          []string  `json:"domains"`
	IPPort           int       `json:"ip_port,omitempty"`
	IPDefault        bool      `json:"ip_default,omitempty"`
	Enabled          bool      `json:"enabled"`
	Algorithm        string    `json:"algorithm"`
	HealthPath       string    `json:"health_path"`
	PreserveHost     bool      `json:"preserve_host"`
	HTTPSRedirect    bool      `json:"https_redirect"`
	Backends         []Backend `json:"backends"`
}
type Certificate struct {
	OwnerID   string        `json:"owner_id,omitempty"`
	Domain    string        `json:"domain"`
	Email     string        `json:"email"`
	Status    string        `json:"status"`
	Message   string        `json:"message"`
	UpdatedAt time.Time     `json:"updated_at"`
	ExpiresAt time.Time     `json:"expires_at,omitempty"`
	Installed bool          `json:"installed"`
	Method    string        `json:"method"`
	DNSZone   string        `json:"dns_zone,omitempty"`
	JobID     string        `json:"job_id,omitempty"`
	AutoRenew bool          `json:"auto_renew"`
	Challenge *DNSChallenge `json:"challenge,omitempty"`
}
type DNSChallenge struct {
	ID            string    `json:"id"`
	RecordName    string    `json:"record_name"`
	RecordType    string    `json:"record_type"`
	RecordValue   string    `json:"record_value"`
	Status        string    `json:"status"`
	ExpiresAt     time.Time `json:"expires_at"`
	DeadlineEpoch int64     `json:"deadline_epoch"`
}
type DNSProvider struct {
	OwnerID   string    `json:"owner_id,omitempty"`
	Provider  string    `json:"provider"`
	Zone      string    `json:"zone"`
	KeyHint   string    `json:"key_hint"`
	UpdatedAt time.Time `json:"updated_at"`
}
type AuditEvent struct {
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}
type DiskState struct {
	Resources            *resourceState        `json:"-"`
	AuthorityAudit       []AuditEvent          `json:"authority_audit,omitempty"`
	MemberTrust          []ClusterPeer         `json:"member_trust,omitempty"`
	ControlPeers         []control.Peer        `json:"control_peers,omitempty"`
	MembershipOperations []membershipOperation `json:"membership_operations,omitempty"`
	Revision             uint64                `json:"revision,omitempty"`
	Requests             []authorityReceipt    `json:"authority_requests,omitempty"`
	PeerRules            []PeerRule            `json:"peer_rules,omitempty"`
	Rules                []ProxyRule           `json:"rules"`
	Certificates         []Certificate         `json:"certificates"`
	Events               []AuditEvent          `json:"events"`
	DNSProviders         []DNSProvider         `json:"dns_providers"`
	Nodes                []EnrolledNode        `json:"nodes,omitempty"`
	JoinCodes            []JoinCode            `json:"join_codes,omitempty"`
}
type authorityReceipt struct {
	ID       string `json:"id"`
	Hash     string `json:"hash"`
	Revision uint64 `json:"revision"`
}
type StateStore struct {
	authority *control.Store[DiskState]
	backend   *authorityBackend
	runtime   *control.Store[executionState]
	localMu   sync.Mutex
	path      string
	applied   func(DiskState) error
	appliedMu sync.RWMutex
}

func openStore(path string) (*StateStore, error) {
	data := DiskState{Rules: []ProxyRule{}, Certificates: []Certificate{}, Events: []AuditEvent{}}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) != 0 {
		if err = json.Unmarshal(b, &data); err != nil {
			return nil, fmt.Errorf("read state: %w", err)
		}
	} else if err == nil {
		return nil, errors.New("read state: empty file")
	}
	// A previous process may have stopped while Certbot was running. Permit retry.
	for i := range data.Certificates {
		if data.Certificates[i].Method == "" {
			data.Certificates[i].Method = "http01"
			data.Certificates[i].AutoRenew = true
		}
		if data.Certificates[i].Status == "issued" {
			data.Certificates[i].Installed = true
		}
		if data.Certificates[i].Status == "issuing" {
			data.Certificates[i].Status = "interrupted"
			data.Certificates[i].Message = "申请进程已中断，可重新申请；已有证书不受影响"
		}
	}
	authority, err := control.New(path, data)
	if err != nil {
		return nil, err
	}
	return &StateStore{authority: authority, path: path}, nil
}

func (s *StateStore) snapshot() DiskState {
	return s.withExecution(s.authority.Snapshot())
}

func (s *StateStore) update(fn func(*DiskState) error) error {
	s.localMu.Lock()
	defer s.localMu.Unlock()
	var execution executionState
	requestID := ""
	err := s.authority.Update(func(d *DiskState) error {
		beforeResources := s.authority.Snapshot().Resources
		*d = s.withExecution(*d)
		lastAudit := time.Time{}
		if len(d.Events) > 0 {
			lastAudit = d.Events[len(d.Events)-1].At
		}
		if err := fn(d); err != nil {
			return err
		}
		if err := resourceTransition(beforeResources, d.Resources); err != nil {
			return err
		}
		if s.runtime != nil {
			for _, event := range d.Events {
				if event.At.After(lastAudit) {
					d.AuthorityAudit = append(d.AuthorityAudit, event)
				}
			}
			if len(d.AuthorityAudit) > 256 {
				d.AuthorityAudit = d.AuthorityAudit[len(d.AuthorityAudit)-256:]
			}
			execution = executionOf(*d)
			*d = authorityOnly(*d)
		}
		d.Revision++
		hash, err := authorityHash(*d)
		if err != nil {
			return err
		}
		d.Requests = append(d.Requests, authorityReceipt{ID: security.RandomID(), Hash: hash, Revision: d.Revision})
		requestID = d.Requests[len(d.Requests)-1].ID
		if len(d.Requests) > 256 {
			d.Requests = d.Requests[len(d.Requests)-256:]
		}
		return nil
	})
	if err != nil && requestID != "" {
		return fmt.Errorf("authority request %s: %w; query this request before retrying", requestID, err)
	}
	if err == nil && s.runtime != nil {
		err = s.runtime.Update(func(d *executionState) error { *d = execution; return nil })
		if err != nil {
			return fmt.Errorf("authority committed; local execution persistence failed: %w", err)
		}
	}
	return err
}

func authorityHash(d DiskState) (string, error) {
	d.Requests = nil
	raw, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func (s *StateStore) replace(next DiskState) error {
	if err := resourceTransition(s.authority.Snapshot().Resources, next.Resources); err != nil {
		return err
	}
	return s.replaceView(next)
}

// replaceView installs an authenticated, revision-checked cache projection.
// Projection removal on role loss is not deletion of authoritative resources.
func (s *StateStore) replaceView(next DiskState) error {
	if s.runtime != nil {
		next = authorityOnly(next)
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.authority.Replace(raw); err != nil {
		return err
	}
	s.appliedMu.RLock()
	defer s.appliedMu.RUnlock()
	if s.applied != nil {
		return s.applied(next)
	}
	return nil
}

func audit(d *DiskState, action, detail string) {
	d.Events = append(d.Events, AuditEvent{At: time.Now().UTC(), Action: action, Detail: detail})
	if len(d.Events) > 100 {
		d.Events = d.Events[len(d.Events)-100:]
	}
}

func certificateCovers(certificateDomain, host string) bool {
	if certificateDomain == host {
		return true
	}
	if !strings.HasPrefix(certificateDomain, "*.") {
		return false
	}
	suffix := strings.TrimPrefix(certificateDomain, "*")
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(host, suffix)
	return prefix != "" && !strings.Contains(prefix, ".")
}

func backendTarget(raw string) (*url.URL, error) {
	u, err := parseTarget(raw, false)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, errors.New("后端地址需使用内网或回环 IP，例如 http://127.0.0.1:8080")
	}
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return nil, errors.New("后端端口无效")
		}
	}
	return u, nil
}

func validateRule(r *ProxyRule, nodes map[string]NodePolicy) error {
	if len(r.CertificateAsset) > 64 || r.ManagedTLS && len(r.Domains) == 0 {
		return errors.New("受管证书需要域名")
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Domains == nil {
		r.Domains = []string{}
	}
	if r.Name == "" || len(r.Name) > 100 || (len(r.Domains) == 0 && r.IPPort == 0 && !r.IPDefault) || len(r.Domains) > 20 || len(r.Backends) == 0 || len(r.Backends) > 32 {
		return errors.New("请填写名称、域名或 IP 入口，以及 1–32 个后端")
	}
	if r.IPPort != 0 && !validIPPort(r.IPPort) {
		return errors.New("IP 入口端口需为 9443–9452")
	}
	if r.Algorithm != "round_robin" && r.Algorithm != "least_conn" {
		return errors.New("负载均衡算法无效")
	}
	if r.HealthPath == "" {
		r.HealthPath = "/"
	}
	u, err := url.ParseRequestURI(r.HealthPath)
	if err != nil || !strings.HasPrefix(r.HealthPath, "/") || strings.HasPrefix(r.HealthPath, "//") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("健康检查路径无效")
	}
	seen := map[string]bool{}
	for i, d := range r.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if !model.ValidDomain(d) || seen[d] {
			return errors.New("域名格式无效或重复；不支持通配符")
		}
		seen[d] = true
		r.Domains[i] = d
	}
	seenBackend := map[string]bool{}
	for i, b := range r.Backends {
		if _, ok := nodes[b.NodeID]; !ok {
			return errors.New("所选节点不存在")
		}
		target, err := backendTarget(b.Target)
		if err != nil {
			return err
		}
		r.Backends[i].Target = target.String()
		if b.Weight < 1 || b.Weight > 100 {
			return errors.New("后端权重需为 1–100")
		}
		key := b.NodeID + "|" + target.String()
		if seenBackend[key] {
			return errors.New("后端重复")
		}
		seenBackend[key] = true
	}
	return nil
}

func validIPPort(port int) bool { return port >= 9443 && port <= 9452 }
func ipEntryPorts() []int {
	ports := []int{}
	for p := 9443; p <= 9452; p++ {
		ports = append(ports, p)
	}
	return ports
}
