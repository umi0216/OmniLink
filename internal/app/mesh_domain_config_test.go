package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"stunturn/internal/model"
	"testing"
)

func TestMeshDomainConfigurationPersistenceAndPreview(t *testing.T) {
	m, _, configs, _ := twoDomainFixture(t)
	m.meshDomains = map[string]*nativeMesh{}
	c := configs[1]
	c.Isolated = true
	c.LocalNode = m.snapshot().NodeID
	socket := filepath.Join(t.TempDir(), "domains.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/domains" {
			t.Errorf("preview mutated OS: %s %s", r.Method, r.URL.Path)
			http.Error(w, "denied", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"available":true,"domains":[]}`))
	})}
	go server.Serve(l)
	defer server.Close()
	m.config.NetworkSocket = socket
	headers := clientLogin(t, m)
	h := m.Handler()
	if r := call(h, "POST", "/api/mesh-domains?operation=plan", c, headers); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if len(m.meshDomains) != 0 {
		t.Fatal("preview persisted a domain")
	}
	if _, err = os.Stat(m.meshDomainFile()); !os.IsNotExist(err) {
		t.Fatal("preview wrote domain store", err)
	}
	if r := call(h, "POST", "/api/mesh-domains", c, headers); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	id := m.meshDomainID(c)
	if r := call(h, "GET", "/api/mesh-domains/"+id, nil, headers); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if err = m.openMeshDomains(); err != nil {
		t.Fatal(err)
	}
	n := m.findMeshDomain(id)
	if n == nil || model.Digest(n.config()) != model.Digest(c) || n.domainRef() != nil {
		t.Fatal("configuration lost or kernel instance invented after restart")
	}
	// The fixture's persisted enrollment has no node ID. A forgotten identity
	// must not prevent the panel starting or transfer this intent to a new node.
	restarted, err := NewClientManager(m.config)
	if err != nil {
		t.Fatal("forgotten enrollment prevented startup", err)
	}
	retained := restarted.findMeshDomain(id)
	if retained == nil || retained.config().LocalNode != "consumer" || restarted.snapshot().NodeID != "" {
		t.Fatal("namespace identity not retained independently")
	}
	changed := c
	changed.Isolated = false
	if r := call(h, "POST", "/api/mesh-domains/"+id, changed, headers); r.Code != 409 {
		t.Fatal("namespace silently moved to host", r.Code)
	}
	changed = c
	changed.Ownership.RoutingDomain = "another"
	if r := call(h, "POST", "/api/mesh-domains/"+id, changed, headers); r.Code != 409 {
		t.Fatal("runtime identity changed", r.Code)
	}
	if r := call(h, "DELETE", "/api/mesh-domains/"+id, nil, headers); r.Code != 409 {
		t.Fatal("running intent removed", r.Code)
	}
	changed = c
	changed.Enabled = false
	if r := call(h, "POST", "/api/mesh-domains/"+id, changed, headers); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if r := call(h, "DELETE", "/api/mesh-domains/"+id, nil, headers); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	if len(m.meshDomains) != 0 {
		t.Fatal("configuration not removed")
	}
	var disk meshDomainsDisk
	b, err := os.ReadFile(m.meshDomainFile())
	if err != nil || json.Unmarshal(b, &disk) != nil || len(disk.Configs) != 0 {
		t.Fatal("removed intent survived disk", err)
	}
}

func TestMeshDomainFailedSaveAndHostFallbackDenied(t *testing.T) {
	m, _, configs, _ := twoDomainFixture(t)
	m.meshDomains = map[string]*nativeMesh{}
	c := configs[1]
	c.Isolated = true
	c.LocalNode = m.snapshot().NodeID
	n := &nativeMesh{status: "stopped"}
	if err := os.Mkdir(m.meshDomainFile(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.saveMeshConfig(n, c); err == nil {
		t.Fatal("disk failure ignored")
	}
	if len(m.meshDomains) != 0 || n.config().Network != "" {
		t.Fatal("failed save changed runtime")
	}
	n.Config = c
	if err := m.meshRuntimeHelper(context.Background(), n, "plan", nil, nil); err == nil {
		t.Fatal("missing namespace fell back to host helper")
	}
	if err := m.validateMeshPlacement(m.native, c); err == nil {
		t.Fatal("host implicitly migrated")
	}
	c.Forward = true
	if err := m.validateMeshPlacement(n, c); err == nil {
		t.Fatal("namespace implicitly took host forwarding")
	}
}
