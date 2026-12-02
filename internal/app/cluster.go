package app

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"

	"stunturn/internal/cluster"
	"stunturn/internal/httpx"
)

type ClusterConfig = cluster.Config
type ClusterPeer = cluster.Peer
type CoordinatorEndpoint = cluster.Endpoint

type clusterState struct{ store *StateStore }

func (s *clusterState) Snapshot() ([]byte, error) { return json.Marshal(s.store.authority.Snapshot()) }
func (s *clusterState) Replace(raw []byte) error {
	var d DiskState
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	current := s.store.authority.Snapshot()
	if d.Revision < current.Revision {
		return nil
	}
	return s.store.replace(d)
}
func (s *clusterState) Seed() error { return s.store.update(func(*DiskState) error { return nil }) }
func newNodeCluster(ctx context.Context, c ClusterConfig, key ed25519.PrivateKey, store *StateStore) (*cluster.Node, error) {
	// Schema-v1 clients still follow the leader's console URL. Preserve that
	// compatibility policy here, not in consensus. Explicit [] disables it for
	// deployments whose controller clients do not require a public console.
	if c.LeaderPreference == nil {
		c.LeaderPreference = []string{}
		for _, peer := range c.Peers {
			if peer.ControlURL != "" && peer.Suffrage != "nonvoter" {
				c.LeaderPreference = append(c.LeaderPreference, peer.ID)
			}
		}
	}
	n, err := cluster.New(ctx, c, key, &clusterState{store})
	if err != nil {
		return nil, err
	}
	store.backend = &authorityBackend{node: n}
	if err := store.authority.Bind(store.backend); err != nil {
		n.Close()
		return nil, err
	}
	store.appliedMu.Lock()
	store.applied = func(d DiskState) error {
		if d.MemberTrust != nil {
			return n.SetPeers(d.MemberTrust)
		}
		return nil
	}
	store.appliedMu.Unlock()
	if err := store.applied(store.authority.Snapshot()); err != nil {
		n.Close()
		return nil, err
	}
	return n, nil
}
func (g *Gateway) clusterGate(next http.Handler) http.Handler {
	if g.plane != nil && g.plane.active {
		return g.activeGate(next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.cluster == nil {
			next.ServeHTTP(w, r)
			return
		}
		path := r.URL.Path
		if r.Method != "GET" && (stringsHasPrefix(path, "/api/certificates") || stringsHasPrefix(path, "/api/dns/")) {
			owner := ""
			for _, peer := range g.cluster.Configuration().Peers {
				if peer.ControlURL != "" {
					owner = peer.ID
					break
				}
			}
			if g.cluster.Configuration().ID != owner {
				httpx.Error(w, 409, errors.New("证书私钥与 DNS 凭据保留在证书所属节点；请在原证书节点成为主节点后操作"))
				return
			}
		}
		if path == "/node-api/cluster" {
			if _, ok := g.enrolledIdentity(r); !ok {
				httpx.Error(w, 401, errors.New("节点身份无效"))
				return
			}
			httpx.Reply(w, 200, map[string]any{"leader": g.cluster.Leader(), "endpoints": g.cluster.Endpoints()})
			return
		}
		control := len(path) >= 10 && path[:10] == "/node-api/"
		mutation := (r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS") && path != "/api/login" && path != "/api/logout" && path != "/api/account" && path != "/api/profile" && !stringsHasPrefix(path, "/api/local/")
		if control || mutation || stringsHasPrefix(path, "/api/operations/") || stringsHasPrefix(path, "/api/managed/") {
			if err := g.cluster.Quorum(); err != nil {
				httpx.Reply(w, 503, map[string]any{"error": "协调节点不可写，请连接当前主节点；无多数派时停止授权", "leader": g.cluster.Leader()})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (g *Gateway) activeGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if stringsHasPrefix(path, "/node-api/") && !g.roleAllowed("coordinator") {
			if !(g.roleAllowed("relay") && stringsHasPrefix(path, "/node-api/peer/")) {
				http.NotFound(w, r)
				return
			}
		}
		if path == "/node-api/cluster" {
			if !g.plane.cached() {
				httpx.Error(w, 503, errors.New("授权缓存已过期，等待控制面恢复"))
				return
			}
			if _, ok := g.enrolledIdentity(r); !ok {
				httpx.Error(w, 401, errors.New("节点身份无效"))
				return
			}
			endpoints := g.plane.coordinatorEndpoints()
			httpx.Reply(w, 200, map[string]any{"active_active": true, "peer_rendezvous_local": len(endpoints) > 0, "endpoints": endpoints, "authorization_until": g.plane.until()})
			return
		}
		if (stringsHasPrefix(path, "/node-api/") && path != "/node-api/enroll") || path == "/v1/register" {
			if !g.plane.cached() {
				httpx.Error(w, 503, errors.New("授权缓存已过期，等待控制面恢复"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
func stringsHasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }
