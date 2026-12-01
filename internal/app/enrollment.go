package app

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/security"
)

type EnrolledNode struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Token     string    `json:"token"`
	PublicKey string    `json:"public_key"`
	CreatedAt time.Time `json:"created_at"`
	PathMode  string    `json:"path_mode,omitempty"`
}
type JoinCode struct {
	ID        string    `json:"id"`
	Hash      string    `json:"hash"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedBy    string    `json:"used_by,omitempty"`
}
type enrollmentRequest struct {
	Code      string `json:"code"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Proof     []byte `json:"proof"`
}
type enrollmentResponse struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	Token  string `json:"token"`
}

func policiesFrom(configured map[string]NodePolicy, enrolled []EnrolledNode) map[string]NodePolicy {
	nodes := make(map[string]NodePolicy, len(configured)+len(enrolled))
	for id, node := range configured {
		nodes[id] = node
	}
	for _, node := range enrolled {
		nodes[node.ID] = NodePolicy{Token: node.Token, AgentURL: "http://" + node.ID + ".node", reverse: true, name: node.Name}
	}
	return nodes
}
func (g *Gateway) nodePolicies() map[string]NodePolicy {
	return policiesFrom(g.config.Nodes, g.store.snapshot().Nodes)
}

func certificatePin(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("入口证书格式无效")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(hash[:]), nil
}
func joinPin(code string) (string, error) {
	parts := strings.Split(strings.TrimSpace(code), ".")
	if len(parts) != 3 || parts[0] != "HN1" || len(parts[1]) != 64 || len(parts[2]) != 48 {
		return "", errors.New("入网码格式无效，请完整复制公网面板生成的入网码")
	}
	if _, err := hex.DecodeString(parts[1] + parts[2]); err != nil {
		return "", errors.New("入网码格式无效")
	}
	return parts[1], nil
}
func (g *Gateway) createJoinCode(w http.ResponseWriter, r *http.Request) {
	path := g.config.EnrollmentCertificate
	if path == "" {
		path = "/etc/stun-turn/console.crt"
	}
	pin, err := certificatePin(path)
	if err != nil {
		httpx.Error(w, 400, errors.New("暂不能读取入口公共证书，请检查公网节点证书配置"))
		return
	}
	code := "HN1." + pin + "." + security.RandomID()
	expires := g.now().Add(10 * time.Minute)
	err = g.store.update(func(d *DiskState) error {
		active := []JoinCode{}
		for _, c := range d.JoinCodes {
			if g.now().Before(c.ExpiresAt) {
				active = append(active, c)
			}
		}
		if len(active) >= 64 {
			return errors.New("有效入网码过多，请等待现有码过期")
		}
		d.JoinCodes = append(active, JoinCode{ID: security.RandomID(), Hash: sessionKey(code), ExpiresAt: expires})
		audit(d, "node.invite", "生成限时入网码")
		return nil
	})
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	httpx.Reply(w, 200, map[string]any{"code": code, "expires_at": expires, "gateway_url": "https://" + r.Host})
}
func (g *Gateway) enrollNode(w http.ResponseWriter, r *http.Request) {
	if !g.enrollLimiter.allowLogin(r) {
		httpx.Error(w, 429, errors.New("注册尝试过于频繁，请稍后重试"))
		return
	}
	var input enrollmentRequest
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	input.Code = strings.TrimSpace(input.Code)
	input.Name = strings.TrimSpace(input.Name)
	pub, err := base64.RawURLEncoding.DecodeString(input.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || len(input.Code) > 256 || input.Name == "" || len(input.Name) > 100 ||
		!ed25519.Verify(pub, []byte("stunturn-enroll-v1:"+input.Code), input.Proof) {
		httpx.Error(w, 400, errors.New("节点名称或身份凭据无效"))
		return
	}
	if _, err = joinPin(input.Code); err != nil {
		httpx.Error(w, 401, errors.New("入网码无效、已使用或已过期"))
		return
	}
	var accepted EnrolledNode
	changed := false
	g.enrollMu.Lock()
	err = g.store.update(func(d *DiskState) error {
		for i, c := range d.JoinCodes {
			if !security.TokenOK(c.Hash, sessionKey(input.Code)) || !g.now().Before(c.ExpiresAt) {
				continue
			}
			if c.UsedBy != "" {
				for _, node := range d.Nodes {
					if node.ID == c.UsedBy && node.PublicKey == input.PublicKey {
						accepted = node
						return nil
					}
				}
				break
			}
			for j, node := range d.Nodes {
				if node.PublicKey == input.PublicKey {
					accepted = node
					accepted.Name = input.Name
					accepted.Token = security.RandomID()
					d.Nodes[j] = accepted
					d.JoinCodes[i].UsedBy = accepted.ID
					changed = true
					audit(d, "node.join", accepted.Name)
					return nil
				}
			}
			if len(d.Nodes)+len(g.config.Nodes) >= 256 {
				return errors.New("节点数量已达上限")
			}
			accepted = EnrolledNode{ID: "node-" + hex.EncodeToString(security.RandomBytes(8)), Name: input.Name, Token: security.RandomID(), PublicKey: input.PublicKey, CreatedAt: g.now()}
			d.Nodes = append(d.Nodes, accepted)
			d.JoinCodes[i].UsedBy = accepted.ID
			changed = true
			audit(d, "node.join", accepted.Name)
			return nil
		}
		return errors.New("入网码无效、已使用或已过期")
	})
	if err == nil && changed {
		g.disconnectNode(accepted.ID)
	}
	g.enrollMu.Unlock()
	if err != nil {
		httpx.Error(w, 401, err)
		return
	}
	httpx.Reply(w, 200, enrollmentResponse{NodeID: accepted.ID, Name: accepted.Name, Token: accepted.Token})
}
func (g *Gateway) enrolledIdentity(r *http.Request) (EnrolledNode, bool) {
	id := r.Header.Get("X-Node-ID")
	for _, node := range g.store.snapshot().Nodes {
		if node.ID == id && bearerOK(r, node.Token) {
			return node, true
		}
	}
	return EnrolledNode{}, false
}
func (g *Gateway) removeNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g.enrollMu.Lock()
	err := g.store.update(func(d *DiskState) error {
		for _, p := range d.PeerRules {
			if p.Provider == id || p.Consumer == id {
				return errors.New("请先删除引用该节点的互访授权")
			}
		}
		for _, rule := range d.Rules {
			for _, b := range rule.Backends {
				if b.NodeID == id {
					return errors.New("请先删除引用该节点的代理后端")
				}
			}
		}
		for i, node := range d.Nodes {
			if node.ID == id {
				d.Nodes = append(d.Nodes[:i], d.Nodes[i+1:]...)
				if d.Resources != nil {
					for j, a := range d.Resources.TLSAssets {
						if a.Owner == id {
							d.Resources.TLSAssets[j].Enabled = false
						}
					}
					for j, a := range d.Resources.TLSGrants {
						if a.Consumer == id {
							d.Resources.TLSGrants[j].Enabled = false
						}
					}
				}
				audit(d, "node.remove", node.Name)
				return nil
			}
		}
		return errors.New("节点不存在，或属于静态配置节点")
	})
	if err == nil {
		g.disconnectNode(id)
	}
	g.enrollMu.Unlock()
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	httpx.Reply(w, 200, map[string]bool{"ok": true})
}
