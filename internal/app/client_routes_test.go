package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A Controller without a public console still serves the local Agent panel.
// Test the assembled mux: method-specific root routes must not conflict with
// the signed internal endpoint, which accepts several HTTP methods.
func TestClientPanelWithControlPlane(t *testing.T) {
	m := managerFixture(t)
	m.plane = &nodePlane{}
	h := m.Handler()
	for path, want := range map[string]int{"/": 200, "/missing": 404, "/api/state": 401} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
		if r.Code != want {
			t.Fatalf("%s: got %d, want %d", path, r.Code, want)
		}
	}
}
