package network

import (
	"context"
	"errors"
	"net/http"
	"time"

	"stunturn/internal/httpx"
)

// The surrounding helper listener checks SO_PEERCRED. All payloads are typed;
// none can name an nft table, executable, shell command or state-file path.
func ServerFirewallHandler(m *ServerFirewallManager, allow bool, next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", next)
	mux.HandleFunc("GET /server-firewall", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if m == nil {
			httpx.Reply(w, 200, ServerFirewallStatus{Policy: defaultServerFirewall(), Error: "未启用本机防火墙助手"})
			return
		}
		s := m.Status(r.Context())
		s.Available = allow
		if !allow && s.Error == "" {
			s.Error = "本机防火墙编辑未启用"
		}
		httpx.Reply(w, 200, s)
	})
	for _, action := range []string{"plan", "apply", "confirm", "rollback", "restore"} {
		mux.HandleFunc("POST /server-firewall/"+action, func(w http.ResponseWriter, r *http.Request) {
			if m == nil || !allow && (action == "plan" || action == "apply") {
				httpx.Error(w, 409, errors.New("未启用本机防火墙编辑"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			defer cancel()
			var result any
			var err error
			switch action {
			case "plan":
				var v ServerFirewallDraft
				if err = httpx.Decode(w, r, &v); err == nil {
					result, err = m.Plan(ctx, v)
				} else {
					httpx.Error(w, 400, err)
					return
				}
			case "apply":
				var v ServerFirewallPlan
				if err = httpx.Decode(w, r, &v); err == nil {
					result, err = m.Apply(ctx, v)
				} else {
					httpx.Error(w, 400, err)
					return
				}
			case "confirm", "rollback":
				var v struct {
					Token string `json:"token"`
				}
				if err = httpx.Decode(w, r, &v); err != nil {
					httpx.Error(w, 400, err)
					return
				}
				if action == "confirm" {
					result, err = m.Confirm(ctx, v.Token)
				} else {
					result, err = m.Rollback(ctx, v.Token)
				}
			case "restore":
				var v struct {
					Revision uint64 `json:"revision"`
				}
				if err = httpx.Decode(w, r, &v); err != nil {
					httpx.Error(w, 400, err)
					return
				}
				result, err = m.RestoreConfirmed(ctx, v.Revision)
			}
			w.Header().Set("Cache-Control", "no-store")
			if err != nil {
				httpx.Error(w, 409, err)
				return
			}
			httpx.Reply(w, 200, result)
		})
	}
	return mux
}
