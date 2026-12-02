package network

import (
	"context"
	"net/http"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/platform/system"
)

type TransactionRef struct {
	Owner       Owner  `json:"owner"`
	Transaction string `json:"transaction"`
}

// Handler is only served over the helper's UID-authenticated Unix socket. The
// application separately enforces its administrator session and CSRF checks.
func Handler(m *Transactions) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /firewall", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.ContentLength != 0 {
			http.Error(w, "firewall snapshot accepts no parameters", http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		httpx.Reply(w, http.StatusOK, system.ReadFirewall(r.Context()))
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, 200, map[string]any{"available": true, "capabilities": m.Capabilities(r.Context()), "transactions": m.List()})
	})
	mux.HandleFunc("POST /lease", func(w http.ResponseWriter, r *http.Request) {
		var v GuardLease
		if e := httpx.Decode(w, r, &v); e != nil {
			httpx.Error(w, 400, e)
			return
		}
		if e := m.Renew(r.Context(), v); e != nil {
			httpx.Error(w, 409, e)
			return
		}
		httpx.Reply(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /select", func(w http.ResponseWriter, r *http.Request) {
		var req SelectRequest
		if err := httpx.Decode(w, r, &req); err != nil {
			httpx.Error(w, 400, err)
			return
		}
		selected, err := m.Select(r.Context(), req)
		if err != nil {
			httpx.Error(w, 409, err)
			return
		}
		httpx.Reply(w, 200, selected)
	})
	mux.HandleFunc("POST /plan", func(w http.ResponseWriter, r *http.Request) {
		var v Request
		if e := httpx.Decode(w, r, &v); e != nil {
			httpx.Error(w, 400, e)
			return
		}
		p, e := m.Plan(r.Context(), v)
		if e != nil {
			httpx.Error(w, 409, e)
			return
		}
		httpx.Reply(w, 200, p)
	})
	mux.HandleFunc("POST /apply", func(w http.ResponseWriter, r *http.Request) {
		var v Plan
		if e := httpx.Decode(w, r, &v); e != nil {
			httpx.Error(w, 400, e)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		s, e := m.Apply(ctx, v)
		if e != nil {
			httpx.Reply(w, 409, map[string]any{"error": e.Error(), "status": s})
			return
		}
		httpx.Reply(w, 200, s)
	})
	for _, action := range []string{"confirm", "recover"} {
		mux.HandleFunc("POST /"+action, func(w http.ResponseWriter, r *http.Request) {
			var v TransactionRef
			if e := httpx.Decode(w, r, &v); e != nil {
				httpx.Error(w, 400, e)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			var s Status
			var e error
			if action == "confirm" {
				s, e = m.Confirm(ctx, v.Owner, v.Transaction)
			} else {
				s, e = m.Recover(ctx, v.Owner, v.Transaction)
			}
			if e != nil {
				httpx.Reply(w, 409, map[string]any{"error": e.Error(), "status": s})
				return
			}
			httpx.Reply(w, 200, s)
		})
	}
	return mux
}
