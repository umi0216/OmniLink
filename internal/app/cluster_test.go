package app

import (
	"net/http/httptest"
	"testing"

	"stunturn/internal/cluster"
)

func TestClusterEnabledPanelRoutes(t *testing.T) {
	m := managerFixture(t)
	m.cluster = &cluster.Node{}
	response := httptest.NewRecorder()
	m.Handler().ServeHTTP(response, httptest.NewRequest("GET", "/", nil))
	if response.Code != 200 {
		t.Fatal(response.Code)
	}
}
