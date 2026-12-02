package network

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"stunturn/internal/storage"
)

// Replace is atomic and verifies the exact owned preimage before changing it.
// Restore accepts either side of an interrupted transaction or an absent table;
// it must reject foreign objects rather than erase them.
type ServerFirewallDriver interface {
	Verify(context.Context, ServerFirewallVersion) error
	Check(context.Context, ServerFirewallVersion, ServerFirewallVersion) error
	Replace(context.Context, ServerFirewallVersion, ServerFirewallVersion) error
	Restore(context.Context, ServerFirewallVersion, ServerFirewallVersion) error
}
type serverFirewallLedger struct {
	Schema     int                    `json:"schema"`
	Revision   uint64                 `json:"revision"`
	Current    ServerFirewallVersion  `json:"current"`
	Pending    *ServerFirewallPending `json:"pending,omitempty"`
	RolledBack string                 `json:"rolled_back,omitempty"`
}
type ServerFirewallManager struct {
	trialDeadline time.Time // retains the monotonic clock; never round-tripped through JSON
	mu            sync.Mutex
	path          string
	lock          *os.File
	key           [32]byte
	state         serverFirewallLedger
	driver        ServerFirewallDriver
	now           func() time.Time
	save          func(string, any) error
	timeout       time.Duration
	closed        bool
	lastError     string
}

func firewallToken() string {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b[:])
}
func OpenServerFirewall(directory string, d ServerFirewallDriver, timeout time.Duration) (*ServerFirewallManager, error) {
	if d == nil || timeout < time.Second || timeout > 10*time.Minute {
		return nil, errors.New("invalid host firewall manager")
	}
	if e := os.MkdirAll(directory, 0700); e != nil {
		return nil, e
	}
	st, e := os.Lstat(directory)
	if e != nil {
		return nil, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("host firewall state must be private")
	}
	lock, e := lockLedger(filepath.Join(directory, "lock"))
	if e != nil {
		return nil, e
	}
	m := &ServerFirewallManager{path: filepath.Join(directory, "state.json"), lock: lock, driver: d, timeout: timeout, now: time.Now, save: storage.WriteJSON, state: serverFirewallLedger{Schema: 1, Current: ServerFirewallVersion{Policy: defaultServerFirewall(), Token: firewallToken()}}}
	fail := func(e error) (*ServerFirewallManager, error) { unlockLedger(lock); return nil, e }
	if _, e = rand.Read(m.key[:]); e != nil {
		return fail(e)
	}
	data, e := os.ReadFile(m.path)
	if e == nil {
		if len(data) > 1<<20 {
			return fail(errors.New("host firewall state exceeds limit"))
		}
		if e = json.Unmarshal(data, &m.state); e != nil {
			return fail(e)
		}
		if m.state.Schema != 1 || !validToken(m.state.Current.Token) || ValidateServerFirewall(m.state.Current.Policy) != nil {
			return fail(errors.New("invalid host firewall journal"))
		}
		if p := m.state.Pending; p != nil {
			if !validToken(p.Next.Token) || !validToken(p.PlanID) || p.Deadline.IsZero() || ValidateServerFirewall(p.Next.Policy) != nil {
				return fail(errors.New("invalid pending host firewall journal"))
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return fail(e)
	}
	return m, nil
}
func (m *ServerFirewallManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		unlockLedger(m.lock)
	}
}
func (m *ServerFirewallManager) available() error {
	if m.closed {
		return errors.New("host firewall manager closed")
	}
	return nil
}
func (m *ServerFirewallManager) persist(s serverFirewallLedger) error {
	if e := m.save(m.path, s); e != nil {
		return e
	}
	b, _ := json.Marshal(s)
	var copy serverFirewallLedger
	_ = json.Unmarshal(b, &copy)
	m.state = copy
	return nil
}
func (m *ServerFirewallManager) signature(p ServerFirewallPlan) string {
	p.ID = ""
	b, _ := json.Marshal(p)
	h := hmac.New(sha256.New, m.key[:])
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
func (m *ServerFirewallManager) status() ServerFirewallStatus {
	s := ServerFirewallStatus{Available: true, Revision: m.state.Revision, Policy: m.state.Current.Policy, Pending: m.state.Pending, Error: m.lastError}
	// Never expose mutable journal slices to callers.
	b, _ := json.Marshal(s)
	var out ServerFirewallStatus
	_ = json.Unmarshal(b, &out)
	return out
}
func (m *ServerFirewallManager) Status(ctx context.Context) ServerFirewallStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return ServerFirewallStatus{Error: e.Error()}
	}
	v := m.state.Current
	if m.state.Pending != nil {
		v = m.state.Pending.Next
	}
	if e := m.driver.Verify(ctx, v); e != nil {
		m.lastError = e.Error()
	} else {
		m.lastError = ""
	}
	return m.status()
}
func (m *ServerFirewallManager) Plan(ctx context.Context, d ServerFirewallDraft) (ServerFirewallPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return ServerFirewallPlan{}, e
	}
	if m.state.Pending != nil {
		return ServerFirewallPlan{}, errors.New("请先确认或撤回待确认配置")
	}
	if d.Revision != m.state.Revision {
		return ServerFirewallPlan{}, errors.New("配置已变化，请刷新后重新编辑")
	}
	if e := ValidateServerFirewall(d.Policy); e != nil {
		return ServerFirewallPlan{}, e
	}
	next := ServerFirewallVersion{Policy: d.Policy, Token: firewallToken()}
	if e := m.driver.Check(ctx, m.state.Current, next); e != nil {
		return ServerFirewallPlan{}, e
	}
	p := ServerFirewallPlan{ServerFirewallDraft: d, ExpiresAt: m.now().Add(2 * time.Minute)}
	p.ID = m.signature(p)
	return p, nil
}
func (m *ServerFirewallManager) Apply(ctx context.Context, p ServerFirewallPlan) (ServerFirewallStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return m.status(), e
	}
	if !hmac.Equal([]byte(p.ID), []byte(m.signature(p))) || !m.now().Before(p.ExpiresAt) {
		return m.status(), errors.New("预览已失效，请重新预览")
	}
	if pending := m.state.Pending; pending != nil {
		if pending.PlanID == p.ID && m.now().Before(m.trialDeadline) {
			return m.status(), nil
		}
		return m.status(), errors.New("已有待确认配置")
	}
	if p.Revision != m.state.Revision {
		return m.status(), errors.New("配置已变化，请重新预览")
	}
	if e := ValidateServerFirewall(p.Policy); e != nil {
		return m.status(), e
	}
	next := ServerFirewallVersion{Policy: p.Policy, Token: firewallToken()}
	if e := m.driver.Check(ctx, m.state.Current, next); e != nil {
		return m.status(), e
	}
	state := m.state
	state.Revision++
	deadline := m.now().Add(m.timeout)
	state.Pending = &ServerFirewallPending{Next: next, PlanID: p.ID, Deadline: deadline}
	if e := m.persist(state); e != nil {
		return m.status(), e
	}
	m.trialDeadline = deadline
	if e := m.driver.Replace(ctx, m.state.Current, next); e != nil {
		// Context expiry can conceal a committed netlink transaction. Recovery gets
		// an independent deadline and accepts either exact journalled version.
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		rollbackErr := m.rollback(cleanup)
		return m.status(), errors.Join(e, rollbackErr)
	}
	m.lastError = ""
	return m.status(), nil
}
func (m *ServerFirewallManager) rollback(ctx context.Context) error {
	p := m.state.Pending
	if p == nil {
		return nil
	}
	if e := m.driver.Restore(ctx, m.state.Current, p.Next); e != nil {
		m.lastError = e.Error()
		return e
	}
	state := m.state
	state.Revision++
	state.Pending = nil
	state.RolledBack = p.Next.Token
	if e := m.persist(state); e != nil {
		m.lastError = e.Error()
		return e
	}
	m.lastError = ""
	return nil
}
func (m *ServerFirewallManager) Confirm(ctx context.Context, token string) (ServerFirewallStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return m.status(), e
	}
	p := m.state.Pending
	if p == nil {
		if token == m.state.Current.Token {
			return m.status(), nil
		}
		return m.status(), errors.New("待确认配置不存在")
	}
	if token != p.Next.Token {
		return m.status(), errors.New("配置标识不匹配")
	}
	if !m.now().Before(m.trialDeadline) {
		e := m.rollback(ctx)
		return m.status(), errors.Join(errors.New("确认已超时，配置已进入撤回"), e)
	}
	if e := m.driver.Verify(ctx, p.Next); e != nil {
		return m.status(), e
	}
	// Kernel inspection may itself cross the deadline. Do not confirm a trial
	// merely because the request arrived before the watchdog could acquire mu.
	if !m.now().Before(m.trialDeadline) {
		e := m.rollback(ctx)
		return m.status(), errors.Join(errors.New("确认已超时，配置已进入撤回"), e)
	}
	state := m.state
	state.Revision++
	state.Current = p.Next
	state.Pending = nil
	state.RolledBack = ""
	if e := m.persist(state); e != nil {
		return m.status(), e
	}
	m.lastError = ""
	return m.status(), nil
}
func (m *ServerFirewallManager) Rollback(ctx context.Context, token string) (ServerFirewallStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return m.status(), e
	}
	if m.state.Pending == nil {
		if token != "" && token == m.state.RolledBack {
			return m.status(), nil
		}
		return m.status(), errors.New("待确认配置不存在")
	}
	if token != m.state.Pending.Next.Token {
		return m.status(), errors.New("配置标识不匹配")
	}
	e := m.rollback(ctx)
	return m.status(), e
}

// Startup recovers an interrupted trial and restores a committed policy after
// reboot. Periodic reconciliation checks ownership and expires trials; it never
// silently overwrites a table changed by an external administrator.
func (m *ServerFirewallManager) Reconcile(ctx context.Context, startup bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return e
	}
	if p := m.state.Pending; p != nil {
		if startup || !m.now().Before(m.trialDeadline) {
			return m.rollback(ctx)
		}
		return nil
	}
	var e error
	if startup {
		e = m.driver.Restore(ctx, m.state.Current, m.state.Current)
	} else {
		e = m.driver.Verify(ctx, m.state.Current)
	}
	if e != nil {
		m.lastError = e.Error()
	} else {
		m.lastError = ""
	}
	return e
}

// Expire is a small independent watchdog; routine polling does not repeatedly
// read every kernel rule. A graceful helper shutdown cancels an unfinished trial.
func (m *ServerFirewallManager) Expire(ctx context.Context, shutdown bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return e
	}
	if p := m.state.Pending; p != nil && (shutdown || !m.now().Before(m.trialDeadline)) {
		return m.rollback(ctx)
	}
	return nil
}

func (m *ServerFirewallManager) RestoreConfirmed(ctx context.Context, revision uint64) (ServerFirewallStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.available(); e != nil {
		return m.status(), e
	}
	if m.state.Pending != nil || revision != m.state.Revision {
		return m.status(), errors.New("配置已变化，请刷新后恢复")
	}
	e := m.driver.Restore(ctx, m.state.Current, m.state.Current)
	if e != nil {
		m.lastError = e.Error()
	} else {
		m.lastError = ""
	}
	return m.status(), e
}
