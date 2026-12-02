package app

import (
	"errors"
	"net/http"
	"strings"

	"stunturn/internal/httpx"
	"stunturn/internal/security"
	"stunturn/internal/storage"
)

type nodeProfile struct {
	Name string `json:"name"`
}

func (g *Gateway) renameEnrolledNode(w http.ResponseWriter, r *http.Request) {
	node, ok := g.enrolledIdentity(r)
	if !ok {
		httpx.Error(w, 401, errors.New("unknown node"))
		return
	}
	var in nodeProfile
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if err := security.ValidateNodeName(in.Name); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	err := g.store.update(func(d *DiskState) error {
		for i, n := range d.Nodes {
			if n.ID == node.ID && security.TokenOK(n.Token, node.Token) {
				if n.Name != in.Name {
					d.Nodes[i].Name = in.Name
					audit(d, "node.rename", node.ID+" → "+in.Name)
				}
				return nil
			}
		}
		return errors.New("node revoked")
	})
	if err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.Reply(w, 200, in)
}
func (m *ClientManager) profileAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		s := m.snapshot()
		httpx.Reply(w, 200, map[string]any{"name": s.Name, "node_id": s.NodeID, "raft_member_id": m.raftMemberID, "raft_enabled": m.cluster != nil})
		return
	}
	var in nodeProfile
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if err := security.ValidateNodeName(in.Name); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	// Discovery persists coordinator choices under joinMu; do it before taking
	// that lock, then verify the identity has not changed while discovering.
	m.mu.RLock()
	selected, generation := m.identity, m.generation
	m.mu.RUnlock()
	if selected.ActiveActive {
		m.selectCoordinator(r.Context(), selected, generation)
	}
	// Serialize only the identity transaction with joining/forgetting.
	m.joinMu.Lock()
	defer m.joinMu.Unlock()
	state := m.snapshot()
	if state.NodeID != selected.NodeID || state.Token != selected.Token {
		httpx.Error(w, 409, errors.New("节点接入信息已改变，请重试"))
		return
	}
	if state.NodeID != "" {
		if _, err := resourceRequestWithIdentity(r.Context(), state, "PUT", "/node-api/profile", in); err != nil {
			httpx.Error(w, 409, err)
			return
		}
	}
	// The remote update is idempotent. If local persistence fails, retrying the
	// same name repairs it without changing keys, grants, addresses or connections.
	m.mu.Lock()
	defer m.mu.Unlock()
	state = m.identity
	state.Name = in.Name
	if err := storage.WriteJSON(m.config.StatePath, state); err != nil {
		httpx.Error(w, 500, errors.New("名称保存失败；已入网节点可能已同步，请重试保存"))
		return
	}
	m.identity = state
	httpx.Reply(w, 200, in)
}
