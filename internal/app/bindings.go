package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"net"
	"strconv"
	"stunturn/internal/authorization"
	"stunturn/internal/connectivity"
	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"stunturn/internal/storage"
)

type bindingReceipt struct {
	ID      string              `json:"id"`
	Hash    string              `json:"hash"`
	Binding model.AccessBinding `json:"binding"`
}
type bindingDisk struct {
	Schema   int                   `json:"schema"`
	Network  string                `json:"network"`
	Consumer string                `json:"consumer"`
	Bindings []model.AccessBinding `json:"bindings"`
	Receipts []bindingReceipt      `json:"receipts,omitempty"`
}
type bindingStore struct {
	denialPending   bool
	denials         map[resourceDenial]bool
	denialError     error
	denialExhausted bool
	privateBindings map[string]bool
	mu              sync.Mutex
	migrationMu     sync.Mutex
	path            string
	disk            bindingDisk
	view            *resourceState
	until           time.Time
	lease           authorization.Lease
}

func openBindings(path string) (*bindingStore, error) {
	s := &bindingStore{path: path, disk: bindingDisk{Schema: 1}}
	raw, err := os.ReadFile(path)
	if err == nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&s.disk); err != nil {
			return nil, err
		}
		if decoder.Decode(new(any)) != io.EOF {
			return nil, errors.New("trailing binding data")
		}
		if s.disk.Schema != 1 || len(s.disk.Bindings) > 16 || len(s.disk.Receipts) > 256 {
			return nil, errors.New("unsupported binding store")
		}
		seen := map[string]bool{}
		for _, b := range s.disk.Bindings {
			if validBindingShape(b) != nil || b.Ref.Network != s.disk.Network || b.Consumer != s.disk.Consumer || !dnsJobPattern.MatchString(b.Ref.ID) || seen[b.Ref.ID] {
				return nil, errors.New("invalid local binding")
			}
			seen[b.Ref.ID] = true
		}
		receipts := map[string]bool{}
		for _, r := range s.disk.Receipts {
			if !dnsJobPattern.MatchString(r.ID) || !validDigest(r.Hash) || receipts[r.ID] || validBindingShape(r.Binding) != nil || r.Binding.Consumer != s.disk.Consumer || r.Binding.Ref.Network != s.disk.Network {
				return nil, errors.New("invalid binding receipt")
			}
			receipts[r.ID] = true
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := s.readDenials(); err != nil {
		return nil, err
	}
	return s, nil
}
func (m *ClientManager) bindingReport() []model.AccessBinding {
	if m.bindings == nil {
		return nil
	}
	identity := m.snapshot()
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	if identity.NodeID != m.bindings.disk.Consumer {
		return nil
	}
	return append([]model.AccessBinding(nil), m.bindings.disk.Bindings...)
}
func (m *ClientManager) acceptResourceView(view *resourceState, until time.Time) {
	identity := m.snapshot()
	if m.bindings == nil {
		return
	}
	m.bindings.mu.Lock()
	defer m.bindings.mu.Unlock()
	now := time.Now()
	if view == nil || view.Schema >= 8 && view.ViewFor != identity.NodeID || view.validate() != nil || m.bindings.lease.Confirm(0, now, until, now, 10*time.Minute) != nil {
		m.bindings.view = nil
		m.bindings.until = time.Time{}
		m.bindings.lease.Revoke()
		return
	}
	if err := m.bindings.rememberDenials(view); err != nil {
		m.bindings.view = nil
		m.bindings.until = time.Time{}
		m.bindings.lease.Revoke()
		return
	}
	if m.bindings.privateBindings == nil {
		m.bindings.privateBindings = map[string]bool{}
	}
	for _, b := range m.bindings.disk.Bindings {
		g, ok := view.grant(b.Grant)
		if !ok {
			continue
		}
		s, ok := view.service(g.Service)
		if ok && s.Local.HTTP != nil {
			m.bindings.privateBindings[b.Ref.ID] = true
		}
	}
	m.bindings.view = view
	m.bindings.until = until
}
func (m *ClientManager) checkLocalBinding(p PeerRule) error {
	if p.Binding == nil {
		if p.ResourceGrant != nil {
			return errors.New("missing local binding reference")
		}
		return nil
	}
	if p.ResourceGrant == nil {
		return errors.New("missing resource grant")
	}
	for _, b := range m.bindingReport() {
		if b.Ref == *p.Binding && b.Grant == p.ResourceGrant.Ref && b.Enabled {
			spec, err := model.LegacyAccess(p.Protocol, p.Listen)
			if p.Access != nil {
				spec = *p.Access
				err = nil
			}
			if err != nil || spec.Listen != p.Listen || model.Digest(spec) != model.Digest(b.Access) || p.Mode != b.PathPolicy || p.Execution == nil || p.Execution.Pipeline == nil || p.Execution.Pipeline.Profile != b.Profile {
				return errors.New("assignment differs from local binding intent")
			}
			return nil
		}
	}
	return errors.New("local binding stopped or changed")
}
func (m *ClientManager) checkConsumerGrant(rule PeerRule) error {
	if err := m.checkKnownResourceDenial(rule); err != nil {
		return err
	}
	if m.snapshot().NodeID != rule.Consumer {
		return errors.New("consumer mismatch")
	}
	if err := m.checkLocalBinding(rule); err != nil {
		return err
	}
	m.peering.mu.Lock()
	defer m.peering.mu.Unlock()
	return m.peering.checkGrantLocked(rule)
}

type bindingRequest struct {
	ID       string              `json:"request_id"`
	Expected string              `json:"expected_revision,omitempty"`
	Binding  model.AccessBinding `json:"binding"`
}

func (m *ClientManager) bindingAPI(w http.ResponseWriter, r *http.Request) {
	s := m.bindings
	identity := m.snapshot()
	if r.Method == "GET" {
		httpx.Reply(w, 200, m.bindingRead(identity.NodeID, time.Now()))
		return
	}
	var in bindingRequest
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if !dnsJobPattern.MatchString(in.ID) {
		httpx.Error(w, 400, errors.New("request_id required"))
		return
	}
	hash := model.Digest([]any{r.Method, r.PathValue("id"), in})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, receipt := range s.disk.Receipts {
		if receipt.ID == in.ID {
			if receipt.Hash != hash {
				httpx.Error(w, 409, errors.New("request_id reused"))
			} else {
				httpx.Reply(w, 200, receipt.Binding)
			}
			return
		}
	}
	next := s.disk
	next.Bindings = append([]model.AccessBinding(nil), s.disk.Bindings...)
	next.Receipts = append([]bindingReceipt(nil), s.disk.Receipts...)
	b := in.Binding
	if r.Method == "POST" {
		b.Schema = 1
		b.Consumer = identity.NodeID
		b.Ref = model.ResourceRef{Network: b.Grant.Network, ID: resourceRefID(b.Grant.Network, "binding", in.ID), Revision: security.RandomID()}
	} else {
		found := false
		for i, old := range next.Bindings {
			if old.Ref.ID == r.PathValue("id") {
				if managedNetworkBinding(old, identity.NodeID) != "" {
					httpx.Error(w, 409, errors.New("自动接入由系统管理中的网络配置维护"))
					return
				}
				found = true
				if old.Ref.Revision != in.Expected {
					httpx.Error(w, 409, errors.New("binding revision conflict"))
					return
				}
				if r.Method == "DELETE" {
					b = old
					b.Enabled = false
					next.Bindings = append(next.Bindings[:i], next.Bindings[i+1:]...)
				} else {
					b.Schema = 1
					b.Consumer = identity.NodeID
					b.Ref = old.Ref
					b.Ref.Revision = security.RandomID()
					next.Bindings[i] = b
				}
				break
			}
		}
		if !found {
			httpx.Error(w, 404, errors.New("binding missing"))
			return
		}
	}
	if identity.NodeID == "" || next.Consumer != "" && next.Consumer != identity.NodeID || next.Network != "" && next.Network != b.Ref.Network {
		httpx.Error(w, 409, errors.New("binding store identity or network mismatch"))
		return
	}
	if r.Method != "DELETE" {
		if err := validBindingShape(b); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		if b.Enabled || r.Method == "POST" {
			if s.view == nil || !s.lease.Valid(time.Now()) {
				httpx.Error(w, 409, errors.New("fresh authorization view required"))
				return
			}
			check := b
			check.Enabled = true
			if _, err := s.plan(check); err != nil {
				httpx.Error(w, 409, err)
				return
			}
			if err := validateDomainBindings(s, check); err != nil {
				httpx.Error(w, 409, err)
				return
			}
		}
		for _, other := range next.Bindings {
			if other.Ref.ID != b.Ref.ID && b.Enabled && other.Enabled && model.AccessListenersOverlap(b.Access, other.Access) {
				httpx.Error(w, 409, errors.New("listener already bound"))
				return
			}
		}
		if r.Method == "POST" {
			if len(next.Bindings) >= 16 {
				httpx.Error(w, 409, errors.New("binding limit"))
				return
			}
			next.Bindings = append(next.Bindings, b)
		}
	}
	if len(next.Receipts) >= 256 && b.Enabled {
		httpx.Error(w, 409, errors.New("binding receipt limit"))
		return
	}
	next.Schema = 1
	next.Consumer = identity.NodeID
	next.Network = b.Ref.Network
	if len(next.Receipts) < 256 {
		next.Receipts = append(next.Receipts, bindingReceipt{in.ID, hash, b})
	}
	if err := storage.WriteJSON(s.path, next); err != nil {
		httpx.Error(w, 500, err)
		return
	}
	s.disk = next
	select {
	case m.peering.wake <- struct{}{}:
	default:
	}
	httpx.Reply(w, 200, b)
}
func (m *ClientManager) resourceRequest(ctx context.Context, method, path string, input any) ([]byte, error) {
	state := m.snapshot()
	if state.ActiveActive {
		m.mu.RLock()
		generation := m.generation
		m.mu.RUnlock()
		state = m.selectCoordinator(ctx, state, generation)
	}
	return resourceRequestWithIdentity(ctx, state, method, path, input)
}

// Performs only the authenticated request; callers may hold joinMu after they
// have selected a coordinator and checked that the identity is still current.
func resourceRequestWithIdentity(ctx context.Context, state clientIdentity, method, path string, input any) ([]byte, error) {
	client, err := security.PinnedClient(state.GatewayURL, state.Pin)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, state.GatewayURL+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+state.Token)
	req.Header.Set("X-Node-ID", state.NodeID)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("resource operation returned %d: %s", resp.StatusCode, data)
	}
	return data, nil
}
func (m *ClientManager) publishLocalService(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"request_id"`
	}
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	m.peering.mu.Lock()
	var service model.Service
	for _, s := range m.peering.services {
		if s.ID == r.PathValue("id") {
			service = s
		}
	}
	m.peering.mu.Unlock()
	if service.ID == "" || !m.serviceEnabled(service) {
		httpx.Error(w, 404, errors.New("local service missing"))
		return
	}
	data, err := m.resourceRequest(r.Context(), "POST", "/node-api/resources/services", publishRequest{in.ID, service})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

func validBindingShape(b model.AccessBinding) error {
	if b.Schema != 1 || !validResourceRef(b.Ref) || !validResourceRef(b.Grant) || b.Ref.Network != b.Grant.Network || b.Consumer == "" || len(b.Consumer) > 100 || len(b.Name) > 100 || !connectivity.ValidAccessProfile(b.Profile, b.Access) || !connectivity.ValidMode(b.PathPolicy) {
		return errors.New("invalid binding identity or profile")
	}
	if connectivity.RequiresStreamPath(b.Profile) && b.PathPolicy != "auto" && b.PathPolicy != "https" {
		return errors.New("所选通信承载需要 HTTPS 流路径")
	}
	a := b.Access
	if a.PacketRoute != "" && (a.Mode != "mesh" || !validDigest(a.PacketRoute) || b.Profile == connectivity.NativeIPsecProfile) {
		return errors.New("packet route requires a supported userspace native Mesh carrier")
	}
	if !connectivity.ValidPacketFeatures(a) {
		return errors.New("unsupported packet features")
	}
	if a.Mode != "dns" && a.DNS != nil {
		return errors.New("DNS settings require DNS access")
	}
	if a.Mode == "frame" {
		if a.Protocol != "ethernet" || a.Listen != "" || a.NetworkPlan != "" || len(a.Adapters) != 0 || len(a.Networks) == 0 || len(a.Networks) > 3 || len(a.Families) == 0 || len(a.Families) > 2 {
			return errors.New("invalid Frame access")
		}
		return nil
	}
	if a.Mode == "mesh" {
		if a.Protocol != "ip-native" || a.Listen != "" || a.NetworkPlan != "" || len(a.Networks) > 3 || len(a.Families) > 2 || (b.Profile == connectivity.StreamWireGuardProfile && len(a.Adapters) != 1) {
			return errors.New("invalid Mesh access")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(a.Listen)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || (host != "127.0.0.1" && host != "::1") || n < 1024 || n > 65535 || a.NetworkPlan != "" || len(a.Networks) > 2 || len(a.Families) > 2 || len(a.Adapters) > 1 {
		return errors.New("invalid binding listener or network request")
	}
	switch a.Mode {
	case "dns":
		if err := model.ValidateDNSAccess(a.Protocol, a.DNS); err != nil {
			return err
		}
		if len(a.DNS.Routes) > 0 {
			if err := model.ValidateDomainSelectors(b.Ref.Network, a.DNS.Routes); err != nil {
				return err
			}
		}
		if len(a.Adapters) != 0 {
			return errors.New("DNS access requires native authorized streams")
		}
	case "port":
		if !(a.Protocol == "tcp" && len(a.Adapters) == 0 || a.Protocol == "udp" && len(a.Adapters) == 1 && a.Adapters[0] == connectivity.DatagramStreamAdapter) || len(a.Networks)+len(a.Families) != 0 {
			return errors.New("invalid port access")
		}
	case "proxy":
		if a.Protocol != "http" && a.Protocol != "socks5" && a.Protocol != "socks5-udp" {
			return errors.New("invalid proxy protocol")
		}
	case "packet-listener":
		if a.Protocol != "ipv4" && a.Protocol != "ip" {
			return errors.New("invalid packet access")
		}
	default:
		return errors.New("unsupported access mode")
	}
	return nil
}

func managedNetworkBinding(b model.AccessBinding, node string) string {
	if isManagedMeshBinding(b, node) {
		return "mesh"
	}
	if b.Access.Mode == "frame" && b.Ref.ID == frameBindingID(b.Ref.Network, node, b.Grant) {
		return "frame"
	}
	return ""
}
