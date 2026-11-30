package network

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"stunturn/internal/storage"
)

// Driver is the privileged boundary. Remove must verify the ownership token and
// exact expected object before deletion, and treat an absent object as success.
// An ambiguous or externally modified object must be retained and reported.
type Driver interface {
	Capabilities(context.Context) []Capability
	Validate(Request) error
	Keys(Request) []string
	Check(context.Context, Request) error
	Create(context.Context, Owner, string, Resource) error
	Verify(context.Context, Owner, string, Resource) error
	Remove(context.Context, Owner, string, Resource) error
}

// PreparingDriver captures pre-existing settings inside the privileged boundary.
// The result is covered by the plan signature and journal, and Check must reject
// a changed preimage at apply time. Callers never supply restoration values.
type PreparingDriver interface {
	Prepare(context.Context, Request) (Request, error)
}

// QuiescingDriver closes owned traffic gates before removing any forwarding,
// NAT or routing state. It must tolerate incomplete creates and retries. A
// failed gate check retains all dependencies for explicit recovery.
type QuiescingDriver interface {
	Quiesce(context.Context, Owner, string, []Resource) error
}

// SafetyRestoringDriver may restore only a restrictive traffic gate for a
// confirmed intent after reboot. It must not recreate routes, interfaces or
// authorization leases. Missing forwarding state still requires recovery.
type SafetyRestoringDriver interface {
	RestoreSafety(context.Context, Owner, string, Request) error
}

// RestoreSafety runs before the helper announces startup readiness. Incomplete
// forwarding resources do not prevent management, but a failed restrictive
// gate must never be reported as safely initialized.
func (m *Transactions) RestoreSafety(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return err
	}
	d, ok := m.driver.(SafetyRestoringDriver)
	if !ok {
		return nil
	}
	var result error
	for _, t := range m.state.Entries {
		if t.Phase == "confirmed" {
			result = errors.Join(result, d.RestoreSafety(ctx, t.Request.Owner, t.Token, t.Request))
		}
	}
	return result
}

type transaction struct {
	Selections map[string]selectedAddress `json:"selections,omitempty"`
	Request    Request                    `json:"request"`
	Token      string                     `json:"token"`
	Phase      string                     `json:"phase"`
	Attempted  int                        `json:"attempted"`
	Deadline   time.Time                  `json:"deadline"`
	Error      string                     `json:"error,omitempty"`
}
type ledger struct {
	Schema     int                     `json:"schema"`
	Generation uint64                  `json:"generation"`
	Entries    map[string]*transaction `json:"entries"`
}

// Transactions serializes changes within a process and locks its on-disk ledger
// against another helper. The directory must be private to that helper.
type Transactions struct {
	mu      sync.Mutex
	driver  Driver
	path    string
	lock    *os.File
	key     [32]byte
	state   ledger
	timeout time.Duration
	now     func() time.Time
	save    func(string, any) error
	closed  bool
}

func Open(directory string, driver Driver, confirmTimeout time.Duration) (*Transactions, error) {
	if driver == nil || confirmTimeout < time.Second || confirmTimeout > 10*time.Minute {
		return nil, errors.New("invalid network manager configuration")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("network ledger directory must be private")
	}
	lock, err := lockLedger(filepath.Join(directory, "lock"))
	if err != nil {
		return nil, err
	}
	m := &Transactions{driver: driver, path: filepath.Join(directory, "ledger.json"), lock: lock, timeout: confirmTimeout, now: time.Now, save: storage.WriteJSON, state: ledger{Schema: 1, Entries: map[string]*transaction{}}}
	fail := func(e error) (*Transactions, error) { unlockLedger(lock); return nil, e }
	if _, err = rand.Read(m.key[:]); err != nil {
		return fail(err)
	}
	b, err := os.ReadFile(m.path)
	if err == nil {
		if len(b) > 8<<20 {
			return fail(errors.New("network ledger exceeds size limit"))
		}
		if err = json.Unmarshal(b, &m.state); err != nil {
			return fail(err)
		}
		if m.state.Schema != 1 || m.state.Entries == nil || len(m.state.Entries) > 256 {
			return fail(errors.New("unsupported network ledger"))
		}
		for k, t := range m.state.Entries {
			if t == nil || k != ownerKey(t.Request.Owner) || ValidateRequest(t.Request) != nil || driver.Validate(t.Request) != nil || !validToken(t.Token) || t.Attempted < 0 || t.Attempted > len(t.Request.Resources) {
				return fail(errors.New("invalid network recovery record"))
			}
			if err = validateSelectionJournal(t); err != nil {
				return fail(err)
			}
			switch t.Phase {
			case "applying", "pending", "confirmed", "recovering", "recovery_failed":
			default:
				return fail(errors.New("invalid network recovery phase"))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail(err)
	}
	return m, nil
}
func validToken(v string) bool { b, e := hex.DecodeString(v); return e == nil && len(b) == 32 }
func ownerKey(o Owner) string {
	b, _ := json.Marshal(o)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func (m *Transactions) Capabilities(ctx context.Context) []Capability {
	return m.driver.Capabilities(ctx)
}
func (m *Transactions) signature(p Plan) string {
	p.ID = ""
	b, _ := json.Marshal(p)
	h := hmac.New(sha256.New, m.key[:])
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
func (m *Transactions) available() error {
	if m.closed {
		return errors.New("network manager closed")
	}
	return nil
}
func (m *Transactions) validate(r Request) error {
	if err := ValidateRequest(r); err != nil {
		return err
	}
	if err := m.driver.Validate(r); err != nil {
		return err
	}
	if err := m.validateDependencies(r); err != nil {
		return err
	}
	if len(m.state.Entries) >= 256 {
		return errors.New("network resource capacity reached")
	}
	if _, ok := m.state.Entries[ownerKey(r.Owner)]; ok {
		return errors.New("owner already has resources; release them before replanning")
	}
	keys := map[string]bool{}
	for _, k := range m.driver.Keys(r) {
		keys[k] = true
	}
	for _, t := range m.state.Entries {
		for _, k := range m.driver.Keys(t.Request) {
			if keys[k] {
				return fmt.Errorf("network resource owned by another transaction: %s", k)
			}
		}
	}
	return nil
}
func (m *Transactions) Plan(ctx context.Context, r Request) (Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return Plan{}, err
	}
	// Detach caller-owned slices and RawMessage storage.
	b, err := json.Marshal(r)
	if err != nil {
		return Plan{}, err
	}
	var detached Request
	if err = json.Unmarshal(b, &detached); err != nil {
		return Plan{}, err
	}
	r = detached
	if err = m.validate(r); err != nil {
		return Plan{}, err
	}
	if d, ok := m.driver.(PreparingDriver); ok {
		r, err = d.Prepare(ctx, r)
		if err != nil {
			return Plan{}, err
		}
		if err = m.validate(r); err != nil {
			return Plan{}, err
		}
	}
	if err = m.driver.Check(ctx, r); err != nil {
		return Plan{}, err
	}
	if err = m.checkDependencies(ctx, r); err != nil {
		return Plan{}, err
	}
	p := Plan{Request: r, BaseRevision: strconv.FormatUint(m.state.Generation, 10), ExpiresAt: m.now().Add(2 * time.Minute)}
	kinds := map[Kind]bool{}
	for _, v := range r.Resources {
		if !kinds[v.Kind] {
			p.Required = append(p.Required, v.Kind)
			kinds[v.Kind] = true
		}
	}
	p.ID = m.signature(p)
	return p, nil
}
func (m *Transactions) persist() error { return m.save(m.path, m.state) }
func (m *Transactions) status(t *transaction, o Owner) Status {
	s := Status{Owner: o, Phase: "idle", Owned: []Resource{}}
	if t == nil {
		return s
	}
	s.Phase = t.Phase
	s.Selection = t.Request.Selection
	for _, v := range t.Selections {
		if v.Applied {
			s.Selected = append(s.Selected, v.AddressSelection)
		}
	}
	s.Transaction = t.Token
	s.Error = t.Error
	s.Owned = append(s.Owned, t.Request.Resources[:t.Attempted]...)
	if t.Phase == "confirmed" || t.Phase == "pending" {
		s.AppliedRevision = t.Request.Revision
	}
	if t.Phase == "pending" {
		d := t.Deadline
		s.ConfirmBefore = &d
	}
	// Status is a detached view of recovery data, never writable by callers.
	b, _ := json.Marshal(s)
	var detached Status
	_ = json.Unmarshal(b, &detached)
	return detached
}
func (m *Transactions) Apply(ctx context.Context, p Plan) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return Status{}, err
	}
	if !hmac.Equal([]byte(p.ID), []byte(m.signature(p))) || !m.now().Before(p.ExpiresAt) || p.BaseRevision != strconv.FormatUint(m.state.Generation, 10) {
		return Status{}, errors.New("stale, modified or expired network plan")
	}
	if err := m.validate(p.Request); err != nil {
		return Status{}, err
	}
	if err := m.driver.Check(ctx, p.Request); err != nil {
		return Status{}, err
	}
	if err := m.checkDependencies(ctx, p.Request); err != nil {
		return Status{}, err
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return Status{}, err
	}
	// Clone again: an API caller must not mutate a journal after Apply returns.
	b, _ := json.Marshal(p.Request)
	var request Request
	_ = json.Unmarshal(b, &request)
	t := &transaction{Request: request, Token: hex.EncodeToString(token[:]), Phase: "applying", Deadline: m.now().Add(m.timeout)}
	key := ownerKey(request.Owner)
	m.state.Entries[key] = t
	m.state.Generation++
	if err := m.persist(); err != nil {
		return m.status(t, request.Owner), err
	}
	fail := func(err error) (Status, error) {
		t.Error = err.Error()
		recoveryErr := m.rollbackLocked(context.WithoutCancel(ctx), key)
		return m.status(m.state.Entries[key], request.Owner), errors.Join(err, recoveryErr)
	}
	for i, r := range request.Resources {
		if !m.now().Before(t.Deadline) {
			return fail(errors.New("network apply confirmation deadline elapsed"))
		}
		t.Attempted = i + 1
		if err := m.persist(); err != nil {
			return fail(err)
		}
		if err := m.driver.Create(ctx, request.Owner, t.Token, r); err != nil {
			return fail(err)
		}
		if err := m.driver.Verify(ctx, request.Owner, t.Token, r); err != nil {
			return fail(err)
		}
	}
	t.Phase = "pending"
	if err := m.persist(); err != nil {
		return fail(err)
	}
	return m.status(t, request.Owner), nil
}
func (m *Transactions) Status(_ context.Context, o Owner) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return Status{}, err
	}
	return m.status(m.state.Entries[ownerKey(o)], o), nil
}
func (m *Transactions) Confirm(ctx context.Context, o Owner, token string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return Status{}, err
	}
	key := ownerKey(o)
	t := m.state.Entries[key]
	if t == nil || t.Token != token || (t.Phase != "pending" && t.Phase != "confirmed") {
		return Status{}, errors.New("network transaction does not match")
	}
	if t.Phase == "pending" && !m.now().Before(t.Deadline) {
		err := m.rollbackLocked(context.WithoutCancel(ctx), key)
		return m.status(m.state.Entries[key], o), errors.Join(errors.New("confirmation expired"), err)
	}
	for _, r := range t.Request.Resources {
		if err := m.driver.Verify(ctx, o, token, r); err != nil {
			return m.status(t, o), err
		}
	}
	if t.Phase == "pending" && !m.now().Before(t.Deadline) {
		err := m.rollbackLocked(context.WithoutCancel(ctx), key)
		return m.status(m.state.Entries[key], o), errors.Join(errors.New("confirmation expired during verification"), err)
	}
	previous := t.Phase
	previousError := t.Error
	t.Error = ""
	t.Phase = "confirmed"
	if err := m.persist(); err != nil {
		t.Phase = previous
		t.Error = previousError
		return m.status(t, o), err
	}
	return m.status(t, o), nil
}
func (m *Transactions) Recover(ctx context.Context, o Owner, token string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return Status{}, err
	}
	key := ownerKey(o)
	t := m.state.Entries[key]
	if t == nil || t.Token != token {
		return Status{}, errors.New("network transaction does not match")
	}
	if m.hasDependents(o, token) {
		return m.status(t, o), errors.New("release dependent default capture before removing this packet interface")
	}
	err := m.rollbackLocked(ctx, key)
	return m.status(m.state.Entries[key], o), err
}
func (m *Transactions) rollbackLocked(ctx context.Context, key string) error {
	t := m.state.Entries[key]
	if t == nil {
		return nil
	}
	t.Phase = "recovering"
	if err := m.persist(); err != nil {
		return err
	}
	if d, ok := m.driver.(QuiescingDriver); ok {
		if err := d.Quiesce(ctx, t.Request.Owner, t.Token, t.Request.Resources[:t.Attempted]); err != nil {
			t.Phase = "recovery_failed"
			t.Error = err.Error()
			return errors.Join(err, m.persist())
		}
	}
	if err := m.pruneSelections(ctx, t, true); err != nil {
		t.Phase = "recovery_failed"
		t.Error = err.Error()
		return errors.Join(err, m.persist())
	}
	// Stop at the first ambiguous object; removing its dependencies could damage
	// the foreign configuration. Keep both the ledger and remaining resources.
	for t.Attempted > 0 {
		r := t.Request.Resources[t.Attempted-1]
		if err := m.driver.Remove(ctx, t.Request.Owner, t.Token, r); err != nil {
			t.Phase = "recovery_failed"
			t.Error = err.Error()
			return errors.Join(err, m.persist())
		}
		t.Attempted--
		if err := m.persist(); err != nil {
			return err
		}
	}
	delete(m.state.Entries, key)
	m.state.Generation++
	if err := m.persist(); err != nil {
		m.state.Entries[key] = t
		return err
	}
	return nil
}

// Reconcile must run before serving requests and periodically thereafter. A
// restarted helper rolls back unconfirmed work immediately, even before its TTL.
// Confirmed work is verified, never blindly re-created after a host reboot.
func (m *Transactions) Reconcile(ctx context.Context, startup bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.available(); err != nil {
		return err
	}
	var result error
	for key, t := range m.state.Entries {
		if t.Phase == "confirmed" {
			issue := ""
			if err := m.pruneSelections(ctx, t, false); err != nil {
				issue = err.Error()
				result = errors.Join(result, err)
			}
			if d, ok := m.driver.(SafetyRestoringDriver); ok {
				if err := d.RestoreSafety(ctx, t.Request.Owner, t.Token, t.Request); err != nil {
					issue = err.Error()
					result = errors.Join(result, err)
				}
			}
			for _, r := range t.Request.Resources {
				if issue != "" {
					break
				}
				if err := m.driver.Verify(ctx, t.Request.Owner, t.Token, r); err != nil {
					issue = err.Error()
					result = errors.Join(result, err)
					break
				}
			}
			if issue == "" {
				for _, v := range t.Selections {
					if err := m.driver.Verify(ctx, t.Request.Owner, t.Token, selectionResource(t.Request, v)); err != nil {
						issue = err.Error()
						result = errors.Join(result, err)
						break
					}
				}
			}
			if t.Error != issue {
				t.Error = issue
				result = errors.Join(result, m.persist())
			}
			continue
		}
		if startup || t.Phase != "pending" || !m.now().Before(t.Deadline) {
			result = errors.Join(result, m.rollbackLocked(ctx, key))
		}
	}
	return result
}
func (m *Transactions) List() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := []Status{}
	for _, t := range m.state.Entries {
		result = append(result, m.status(t, t.Request.Owner))
	}
	return result
}

// Close releases the single-writer lock. The service must Reconcile on restart;
// it must not discard this ledger when shutting down or upgrading the binary.
func (m *Transactions) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	return unlockLedger(m.lock)
}
