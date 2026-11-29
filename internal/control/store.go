// Package control owns the transaction boundary shared by standalone and
// replicated authority stores. It has no dependency on a consensus library.
package control

import (
	"encoding/json"
	"errors"
	"sync"

	"stunturn/internal/storage"
)

// Backend confirms current authority before a transaction and commits its
// result. Commit must apply through Store.Replace before acknowledging success.
// Implementations must not acknowledge an uncommitted proposal as successful.
type Backend interface {
	Prepare() error
	Commit([]byte) error
}

type Consistency uint8

const (
	Cached Consistency = iota
	Linearizable
)

// Store keeps owned, encoded snapshots so callers cannot mutate committed state
// through aliases. Transactions and backend installation are serialized; applying
// a replicated snapshot uses a separate lock to avoid a consensus callback deadlock.
// The on-disk and replication encoding remains T's JSON for legacy compatibility.
type Store[T any] struct {
	tx       sync.Mutex
	mu       sync.RWMutex
	path     string
	raw      []byte
	backend  Backend
	watchers map[chan struct{}]struct{}
}

func New[T any](path string, initial T) (*Store[T], error) {
	raw, err := json.Marshal(initial)
	if err != nil {
		return nil, err
	}
	return &Store[T]{path: path, raw: raw, watchers: map[chan struct{}]struct{}{}}, nil
}

// Bind is a startup operation. Rebinding a running store would silently change
// the source of authority, so it is rejected rather than used as failover.
func (s *Store[T]) Bind(backend Backend) error {
	s.tx.Lock()
	defer s.tx.Unlock()
	if backend == nil || s.backend != nil {
		return errors.New("authority backend is nil or already bound")
	}
	s.backend = backend
	return nil
}

func (s *Store[T]) Snapshot() T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var value T
	// Only successfully marshalled and validated values enter raw.
	if err := json.Unmarshal(s.raw, &value); err != nil {
		panic(err)
	}
	return value
}

// Read never silently downgrades a linearizable read to a cached snapshot.
func (s *Store[T]) Read(consistency Consistency) (T, error) {
	if consistency == Cached {
		return s.Snapshot(), nil
	}
	var zero T
	if consistency != Linearizable {
		return zero, errors.New("invalid read consistency")
	}
	s.tx.Lock()
	defer s.tx.Unlock()
	if s.backend != nil {
		if err := s.backend.Prepare(); err != nil {
			return zero, err
		}
	}
	return s.Snapshot(), nil
}

// Update preserves the same validation/transaction path in both deployment
// modes. The callback must not call Update or a linearizable Read recursively.
func (s *Store[T]) Update(change func(*T) error) error {
	s.tx.Lock()
	defer s.tx.Unlock()
	if s.backend != nil {
		if err := s.backend.Prepare(); err != nil {
			return err
		}
	}
	next := s.Snapshot()
	if err := change(&next); err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if s.backend != nil {
		return s.backend.Commit(raw)
	}
	return s.Replace(raw)
}

// Replace is the durable apply/restore entry point, not a public mutation API.
// Failed validation or persistence leaves the last applied snapshot unchanged.
func (s *Store[T]) Replace(raw []byte) error {
	var next T
	if err := json.Unmarshal(raw, &next); err != nil {
		return err
	}
	owned, err := json.Marshal(next)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := storage.WriteJSON(s.path, next); err != nil {
		return err
	}
	s.raw = owned
	for ch := range s.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

// Subscribe coalesces changes. On every notification the subscriber reads a
// fresh owned snapshot and compares its domain revision; a slow consumer never
// blocks the FSM or mistakes a partial event stream for complete state.
func (s *Store[T]) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.watchers[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() { once.Do(func() { s.mu.Lock(); delete(s.watchers, ch); close(ch); s.mu.Unlock() }) }
}
