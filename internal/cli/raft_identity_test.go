package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stunturn/internal/app"
)

// Exercise the actual RunNode path, not just a prefilled JSON property. The
// first voter adopts the install-time ID and retains it across a Raft restart.
func TestInstallationRaftMemberIDBootstrapsAndRestarts(t *testing.T) {
	in := initFixture(t)
	if e := initialize(in); e != nil {
		t.Fatal(e)
	}
	var c app.NodeConfig
	if e := app.LoadConfig(in.Config, &c); e != nil {
		t.Fatal(e)
	}
	if len(c.RaftMemberID) != 37 || !strings.HasPrefix(c.RaftMemberID, "raft-") || c.Cluster != nil {
		t.Fatal("installation changed topology")
	}
	data, e := os.ReadFile(c.Local.StatePath)
	if e != nil {
		t.Fatal(e)
	}
	var identity struct {
		IdentityKey []byte `json:"identity_key"`
	}
	if e = json.Unmarshal(data, &identity); e != nil {
		t.Fatal(e)
	}
	c.Roles = append(c.Roles, "controller")
	c.Cluster = &app.ClusterConfig{Network: "custom-test-network-identity", Directory: filepath.Join(in.StateDir, "raft"), Bootstrap: true, Peers: []app.ClusterPeer{{ID: c.RaftMemberID, PublicKey: base64.RawURLEncoding.EncodeToString(ed25519.PrivateKey(identity.IdentityKey).Public().(ed25519.PublicKey))}}, LeaderPreference: []string{}}
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	url := "https://" + in.Listen
	for round := 0; round < 2; round++ {
		func() {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- app.RunNode(ctx, c) }()
			defer func() {
				cancel()
				select {
				case e := <-done:
					if e != nil {
						t.Error(e)
					}
				case <-time.After(10 * time.Second):
					t.Error("node did not stop")
				}
			}()
			body, _ := json.Marshal(map[string]string{"username": in.Username, "password": in.Password})
			var cookie *http.Cookie
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				resp, e := client.Post(url+"/api/login", "application/json", bytes.NewReader(body))
				if e == nil {
					resp.Body.Close()
					if resp.StatusCode != 200 {
						t.Fatal(resp.StatusCode)
					}
					cookie = resp.Cookies()[0]
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if cookie == nil {
				t.Fatal("panel did not start")
			}
			request := func(path string) map[string]any {
				t.Helper()
				r, _ := http.NewRequest("GET", url+path, nil)
				r.AddCookie(cookie)
				resp, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != 200 {
					t.Fatal(resp.StatusCode, string(b))
				}
				var v map[string]any
				if e = json.Unmarshal(b, &v); e != nil {
					t.Fatal(e)
				}
				return v
			}
			p := request("/api/profile")
			if p["raft_member_id"] != c.RaftMemberID || p["raft_enabled"] != true {
				t.Fatal(p)
			}
			var status map[string]any
			for time.Now().Before(deadline) {
				status = request("/api/cluster")
				if status["leader_id"] == c.RaftMemberID && status["configuration_committed"] == true {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if status["id"] != c.RaftMemberID || status["leader_id"] != c.RaftMemberID || status["configuration_committed"] != true {
				t.Fatal("chosen ID not active", status)
			}
		}()
	}
	if c.Cluster.ID != "" {
		t.Fatal("caller configuration mutated")
	}
}

func TestSameDisplayNamesHaveIndependentRaftIdentities(t *testing.T) {
	a, b := initFixture(t), initFixture(t)
	b.Name = a.Name
	for _, v := range []initialization{a, b} {
		if e := initialize(v); e != nil {
			t.Fatal(e)
		}
	}
	var ca, cb app.NodeConfig
	if e := app.LoadConfig(a.Config, &ca); e != nil {
		t.Fatal(e)
	}
	if e := app.LoadConfig(b.Config, &cb); e != nil {
		t.Fatal(e)
	}
	if ca.RaftMemberID == cb.RaftMemberID || len(ca.RaftMemberID) != 37 || len(cb.RaftMemberID) != 37 {
		t.Fatal("names affected internal identities")
	}
}
