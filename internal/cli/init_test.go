package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stunturn/internal/app"
)

func initFixture(t *testing.T) initialization {
	t.Helper()
	root := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	l.Close()
	return initialization{filepath.Join(root, "config", "node.json"), filepath.Join(root, "state"), listen, "my-operator", "initial-password-123", "办公节点", "office-control"}
}
func TestInitializationRunsWithChosenAccountAndName(t *testing.T) {
	in := initFixture(t)
	if err := initialize(in); err != nil {
		t.Fatal(err)
	}
	configBefore, _ := os.ReadFile(in.Config)
	identityBefore, _ := os.ReadFile(filepath.Join(in.StateDir, "node-state.json"))
	if bytes.Contains(configBefore, []byte(in.Password)) {
		t.Fatal("plaintext password in config")
	}
	if err := initialize(in); err == nil {
		t.Fatal("reinitialization overwrote existing node")
	}
	configAfter, _ := os.ReadFile(in.Config)
	identityAfter, _ := os.ReadFile(filepath.Join(in.StateDir, "node-state.json"))
	if !bytes.Equal(configBefore, configAfter) || !bytes.Equal(identityBefore, identityAfter) {
		t.Fatal("existing initialization changed")
	}
	var c app.NodeConfig
	if err := app.LoadConfig(in.Config, &c); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.RunNode(ctx, c) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("node did not stop")
		}
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	url := "https://" + in.Listen
	deadline := time.Now().Add(8 * time.Second)
	for {
		resp, err := client.Get(url + "/api/session")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != 401 {
				t.Fatal(resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	body, _ := json.Marshal(map[string]string{"username": in.Username, "password": in.Password})
	resp, err := client.Post(url+"/api/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("chosen account rejected", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", url+"/api/profile", nil)
	req.AddCookie(resp.Cookies()[0])
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(data), in.Name) || !strings.Contains(string(data), in.RaftMemberID) {
		t.Fatal(string(data))
	}
	for _, asset := range []string{"/shared/account.js", "/console/workspace.css"} {
		r, e := client.Get(url + asset)
		if e != nil {
			t.Fatal(e)
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatal(asset, r.StatusCode)
		}
	}
}
func TestInitializationRejectsUnsafeInputsAndOccupiedPort(t *testing.T) {
	for _, change := range []func(*initialization){func(c *initialization) { c.RaftMemberID = "Not Valid" }, func(c *initialization) { c.Username = "bad user" }, func(c *initialization) { c.Password = "short" }, func(c *initialization) { c.Name = "bad\nnode" }, func(c *initialization) { c.Listen = "0.0.0.0:80" }} {
		in := initFixture(t)
		change(&in)
		if err := initialize(in); err == nil {
			t.Fatal("invalid initialization accepted")
		}
		if _, err := os.Stat(in.Config); !os.IsNotExist(err) {
			t.Fatal("invalid input published configuration")
		}
	}
	in := initFixture(t)
	l, err := net.Listen("tcp", in.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err = initialize(in); err == nil {
		t.Fatal("occupied port accepted")
	}
	if _, err = os.Stat(in.Config); !os.IsNotExist(err) {
		t.Fatal("failed initialization published configuration")
	}
}
