package app

import (
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/security"
	"stunturn/internal/storage"
)

// Console credentials are node-local secrets, never replicated by Raft.
type consoleAccount struct {
	Schema   int    `json:"schema"`
	Username string `json:"username"`
	Salt     string `json:"password_salt"`
	Hash     string `json:"password_hash"`
}

func (a *consoleAuth) loadAccount(explicit, statePath string) error {
	a.path = explicit
	if a.path == "" {
		a.path = statePath + ".account.json"
	}
	var account consoleAccount
	err := LoadConfig(a.path, &account)
	if errors.Is(err, os.ErrNotExist) && explicit == "" {
		return security.ValidateUsername(a.username)
	}
	if err != nil {
		return err
	}
	if account.Schema != 1 || len(account.Salt) < 16 || len(account.Hash) != 64 {
		return errors.New("invalid console account file")
	}
	if _, err = hex.DecodeString(account.Hash); err != nil {
		return err
	}
	if err = security.ValidateUsername(account.Username); err != nil {
		return err
	}
	a.username, a.salt, a.hash = account.Username, account.Salt, account.Hash
	return nil
}
func (a *consoleAuth) user() string { a.mu.Lock(); defer a.mu.Unlock(); return a.username }

// Verification and session creation share a lock with rotation: an in-flight
// login cannot reintroduce an old session after credentials have changed.
func (a *consoleAuth) login(w http.ResponseWriter, username, password string) (session, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	valid := a.verifyPasswordLocked(password)
	if !valid || username != a.username {
		return session{}, false
	}
	return a.createLocked(w), true
}
func (a *consoleAuth) accountAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		httpx.Reply(w, 200, map[string]string{"username": a.user()})
		return
	}
	if !a.allowLogin(r) {
		httpx.Error(w, 429, errors.New("操作过于频繁，请稍后重试"))
		return
	}
	var in struct {
		Username        string `json:"username"`
		CurrentPassword string `json:"current_password"`
		Password        string `json:"password"`
	}
	if err := httpx.Decode(w, r, &in); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if err := security.ValidateUsername(in.Username); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// Revalidate the session under the rotation lock, including concurrent requests.
	cookie, err := r.Cookie(a.cookieName)
	if err != nil {
		httpx.Error(w, 401, errors.New("请重新登录"))
		return
	}
	current, ok := a.sessions[sessionKey(cookie.Value)]
	if !ok || time.Now().After(current.Expires) || !mutationOK(r, current) || !a.verifyPasswordLocked(in.CurrentPassword) {
		httpx.Error(w, 403, errors.New("当前密码不正确或会话已失效"))
		return
	}
	salt, hash := a.salt, a.hash
	if in.Password != "" {
		salt, hash, err = security.PasswordHash(in.Password)
		if err != nil {
			httpx.Error(w, 400, err)
			return
		}
	}
	if err = storage.WriteJSON(a.path, consoleAccount{1, in.Username, salt, hash}); err != nil {
		httpx.Error(w, 500, errors.New("账号保存失败，原账号仍有效"))
		return
	}
	a.username, a.salt, a.hash = in.Username, salt, hash
	a.sessions = map[string]session{}
	slog.Info("console account updated; sessions revoked", "username", a.username)
	http.SetCookie(w, &http.Cookie{Name: a.cookieName, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	httpx.Reply(w, 200, map[string]bool{"reauthenticate": true})
}
