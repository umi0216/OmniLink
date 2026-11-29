package app

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIngressPeerMustBeAuthorizedFixedTCP(t *testing.T) {
	m := managerFixture(t)
	m.identity.NodeID = "self"
	for _, protocol := range []string{"http", "socks5", "ip"} {
		m.peering.rules["peer"] = PeerRule{Consumer: "self", Protocol: protocol, Listen: "127.0.0.1:20000"}
		if _, ok := m.ingressTarget(IngressBackend{Peer: "peer"}); ok {
			t.Fatal("proxy type accepted", protocol)
		}
	}
}

func TestManagedAgentUsesSameAuthorizedHandler(t *testing.T) {
	m := managerFixture(t)
	agent := m.localAgent(clientIdentity{NodeID: "node", Token: strings.Repeat("t", 48)})
	req := httptest.NewRequest("GET", "/managed/ingresses", nil)
	r := httptest.NewRecorder()
	agent.Handler().ServeHTTP(r, req)
	if r.Code != 401 {
		t.Fatal(r.Code)
	}
	req.Header.Set(tunnelTokenHeader, strings.Repeat("t", 48))
	r = httptest.NewRecorder()
	agent.Handler().ServeHTTP(r, req)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
}
