package control

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type document struct {
	Values []int `json:"values"`
}
type testBackend struct {
	store      *Store[document]
	prepareErr error
	commitErr  error
}

func (b *testBackend) Prepare() error { return b.prepareErr }
func (b *testBackend) Commit(raw []byte) error {
	if b.commitErr != nil {
		return b.commitErr
	}
	return b.store.Replace(raw)
}

func TestTransactionContract(t *testing.T) {
	for _, replicated := range []bool{false, true} {
		name := "standalone"
		if replicated {
			name = "replicated"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			input := document{Values: []int{1}}
			s, err := New(path, input)
			if err != nil {
				t.Fatal(err)
			}
			input.Values[0] = 999
			if replicated {
				if err := s.Bind(&testBackend{store: s}); err != nil {
					t.Fatal(err)
				}
			}
			var wg sync.WaitGroup
			for i := 0; i < 24; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := s.Update(func(d *document) error { d.Values = append(d.Values, 2); return nil }); err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			got, err := s.Read(Linearizable)
			if err != nil || len(got.Values) != 25 || got.Values[0] != 1 {
				t.Fatalf("lost/aliased transaction: %+v %v", got, err)
			}
			got.Values[0] = 500
			rejected := errors.New("permission denied")
			if err := s.Update(func(d *document) error { d.Values[0] = 7; return rejected }); !errors.Is(err, rejected) {
				t.Fatal(err)
			}
			if s.Snapshot().Values[0] != 1 {
				t.Fatal("failed transaction changed committed state")
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var saved document
			if err = json.Unmarshal(raw, &saved); err != nil || len(saved.Values) != 25 || saved.Values[0] != 1 {
				t.Fatalf("durable state: %s %v", raw, err)
			}
		})
	}
}

func TestAuthorityFailureDoesNotDowngradeOrMutate(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "state.json"), document{Values: []int{1}})
	if err != nil {
		t.Fatal(err)
	}
	denied := errors.New("no quorum")
	b := &testBackend{store: s, prepareErr: denied}
	if err := s.Bind(b); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := s.Update(func(d *document) error { called = true; return nil }); !errors.Is(err, denied) || called {
		t.Fatal("ran transaction without authority", err)
	}
	if _, err := s.Read(Linearizable); !errors.Is(err, denied) {
		t.Fatal("silently downgraded consistency", err)
	}
	if got, err := s.Read(Cached); err != nil || got.Values[0] != 1 {
		t.Fatal(got, err)
	}
	b.prepareErr = nil
	b.commitErr = denied
	if err := s.Update(func(d *document) error { d.Values[0] = 2; return nil }); !errors.Is(err, denied) {
		t.Fatal(err)
	}
	if s.Snapshot().Values[0] != 1 {
		t.Fatal("uncommitted state became visible")
	}
	if err := s.Bind(&testBackend{store: s}); err == nil {
		t.Fatal("rebound authority")
	}
	if _, err := s.Read(Consistency(255)); err == nil {
		t.Fatal("accepted invalid consistency")
	}
}

func TestRestoreAndPersistenceFailureKeepAppliedState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	s, err := New(path, document{Values: []int{1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Replace([]byte(`{"values":[3]}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace([]byte(`{"values":`)); err == nil {
		t.Fatal("accepted corrupt snapshot")
	}
	if s.Snapshot().Values[0] != 3 {
		t.Fatal("corrupt restore altered state")
	}
	// Use an invalid parent path rather than permissions: tests may run as root.
	s.path = filepath.Join(path, "impossible.json")
	if err := s.Update(func(d *document) error { d.Values[0] = 4; return nil }); err == nil {
		t.Fatal("ignored persistence failure")
	}
	if s.Snapshot().Values[0] != 3 {
		t.Fatal("failed persistence became visible")
	}
}
