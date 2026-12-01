package app

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"stunturn/internal/security"
)

type session struct {
	CSRF    string
	Expires time.Time
}
type attempts struct {
	Count int
	Until time.Time
}
type consoleAuth struct {
	mu         sync.Mutex
	sessions   map[string]session
	attempts   map[string]attempts
	salt       string
	hash       string
	cookieName string
	username   string
	path       string
}

func newConsoleAuth(c GatewayConfig) *consoleAuth {
	username := c.Username
	if username == "" {
		username = "admin"
	}
	return &consoleAuth{username: username, sessions: map[string]session{}, attempts: map[string]attempts{}, salt: c.PasswordSalt, hash: c.PasswordHash, cookieName: "st_session"}
}
func sessionKey(raw string) string { h := sha256.Sum256([]byte(raw)); return hex.EncodeToString(h[:]) }
func (a *consoleAuth) verifyPassword(password string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verifyPasswordLocked(password)
}
func (a *consoleAuth) verifyPasswordLocked(password string) bool {
	if len(password) > 256 {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, []byte(a.salt), 210000, 32)
	return err == nil && security.TokenOK(hex.EncodeToString(key), a.hash)
}
func (a *consoleAuth) allowLogin(r *http.Request) bool {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := peer
	// Only a loopback reverse proxy may supply the original client address.
	// Direct node/standby TLS listeners must ignore spoofed forwarding headers.
	if remote := net.ParseIP(peer); remote != nil && remote.IsLoopback() {
		if forwarded := net.ParseIP(r.Header.Get("X-Real-IP")); forwarded != nil {
			ip = forwarded.String()
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for key, v := range a.attempts {
		if now.After(v.Until) {
			delete(a.attempts, key)
		}
	}
	if len(a.attempts) > 10000 {
		return false
	}
	v := a.attempts[ip]
	if now.After(v.Until) {
		v = attempts{Until: now.Add(time.Minute)}
	}
	v.Count++
	a.attempts[ip] = v
	return v.Count <= 10
}
func (a *consoleAuth) create(w http.ResponseWriter) session {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.createLocked(w)
}
func (a *consoleAuth) createLocked(w http.ResponseWriter) session {
	raw := security.RandomID()
	s := session{CSRF: security.RandomID(), Expires: time.Now().Add(12 * time.Hour)}
	for key, v := range a.sessions {
		if time.Now().After(v.Expires) {
			delete(a.sessions, key)
		}
	}
	// Bound memory for an administrator accidentally opening many sessions.
	if len(a.sessions) >= 100 {
		a.sessions = map[string]session{}
	}
	a.sessions[sessionKey(raw)] = s
	http.SetCookie(w, &http.Cookie{Name: a.cookieName, Value: raw, Path: "/", Expires: s.Expires, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return s
}
func (a *consoleAuth) get(r *http.Request) (session, bool) {
	cookie, err := r.Cookie(a.cookieName)
	if err != nil {
		return session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key := sessionKey(cookie.Value)
	s, ok := a.sessions[key]
	if !ok || time.Now().After(s.Expires) {
		delete(a.sessions, key)
		return session{}, false
	}
	return s, true
}
func (a *consoleAuth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(a.cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, sessionKey(c.Value))
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookieName, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	return origin == "" || origin == "https://"+r.Host
}
func mutationOK(r *http.Request, s session) bool {
	return sameOrigin(r) && security.TokenOK(r.Header.Get("X-CSRF-Token"), s.CSRF) && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
}
