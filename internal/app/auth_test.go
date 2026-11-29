package app

import (
	"fmt"
	"net/http/httptest"
	"testing"
)

func TestLoginLimiterIgnoresUntrustedForwardedAddress(t *testing.T) {
	a := newConsoleAuth(GatewayConfig{})
	for i := 0; i < 11; i++ {
		r := httptest.NewRequest("POST", "https://node.example/api/login", nil)
		r.RemoteAddr = "198.51.100.8:50000"
		r.Header.Set("X-Real-IP", fmt.Sprintf("203.0.113.%d", i+1))
		if got := a.allowLogin(r); got != (i < 10) {
			t.Fatalf("attempt %d allowed=%v", i, got)
		}
	}
}
func TestLoginLimiterSeparatesClientsBehindLoopbackProxy(t *testing.T) {
	a := newConsoleAuth(GatewayConfig{})
	for i := 0; i < 11; i++ {
		r := httptest.NewRequest("POST", "https://node.example/api/login", nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("X-Real-IP", fmt.Sprintf("203.0.113.%d", i+1))
		if !a.allowLogin(r) {
			t.Fatal("distinct proxy clients incorrectly shared limit")
		}
	}
}
