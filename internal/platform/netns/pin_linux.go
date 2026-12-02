//go:build linux

package netns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"stunturn/internal/security"
	"stunturn/internal/storage"
)

type record struct {
	Ref         Ref    `json:"ref"`
	Boot        string `json:"boot"`
	Phase       string `json:"phase"`
	Marker      string `json:"marker"`
	MarkerInode uint64 `json:"marker_inode"`
	Device      uint64 `json:"device"`
	Inode       uint64 `json:"inode"`
}
type ledger struct {
	Schema  int               `json:"schema"`
	Entries map[string]record `json:"entries"`
}
type Registry struct {
	mu              sync.Mutex
	directory, boot string
	records         map[string]record
	lock            *os.File
	closed          bool
	fault           error
}

type Entry struct {
	Reference Ref    `json:"reference"`
	Phase     string `json:"phase"`
	Error     string `json:"error,omitempty"`
}

// Entries is an observation, not authorization to adopt or recreate a pin.
// Every operation still revalidates the exact generation and kernel instance.
func (r *Registry) Entries() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Entry, 0, len(r.records))
	for _, record := range r.records {
		entry := Entry{Reference: record.Ref, Phase: record.Phase}
		if r.closed {
			entry.Error = "namespace registry closed"
		} else if r.fault != nil {
			entry.Error = r.fault.Error()
		} else {
			f, err := r.verify(record)
			if err != nil {
				entry.Error = err.Error()
			} else {
				f.Close()
			}
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Reference.Scope.Key() < out[j].Reference.Scope.Key() })
	return out
}

// Open locks a root-private registry. Existing pins survive manager restarts.
// A reboot is distinguished from an unexpectedly removed/replaced live pin.
func Open(directory string) (*Registry, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(directory) {
		return nil, errors.New("namespace registry requires root and absolute private path")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(directory, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0777 != 0700 {
		return nil, errors.New("namespace registry must be root-owned 0700")
	}
	lock, err := os.OpenFile(filepath.Join(directory, "registry.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("namespace registry already open")
	}
	fail := func(err error) (*Registry, error) { lock.Close(); return nil, err }
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fail(err)
	}
	r := &Registry{directory: directory, boot: strings.TrimSpace(string(boot)), lock: lock, records: map[string]record{}}
	f, err := os.OpenFile(filepath.Join(directory, "registry.json"), os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	var disk ledger
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err = d.Decode(&disk); err != nil {
		return fail(err)
	}
	if d.Decode(new(any)) != io.EOF || disk.Schema != 1 || len(disk.Entries) > 16 {
		return fail(errors.New("invalid namespace registry"))
	}
	for key, entry := range disk.Entries {
		if entry.Ref.Scope.Validate() != nil || entry.Ref.Scope.Key() != key || !validToken(entry.Ref.Generation) || !validToken(entry.Marker) || entry.MarkerInode == 0 || entry.Inode == 0 || entry.Device == 0 || entry.Boot == "" || (entry.Phase != "pending" && entry.Phase != "live" && entry.Phase != "removing") {
			return fail(errors.New("invalid namespace ownership record"))
		}
	}
	r.records = disk.Entries
	if r.records == nil {
		r.records = map[string]record{}
	}
	return r, nil
}
func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return r.lock.Close()
}
func (r *Registry) save(key string, entry *record) error {
	if r.fault != nil {
		return r.fault
	}
	next := make(map[string]record, len(r.records)+1)
	for k, v := range r.records {
		next[k] = v
	}
	if entry == nil {
		delete(next, key)
	} else {
		next[key] = *entry
	}
	if err := storage.WriteJSON(filepath.Join(r.directory, "registry.json"), ledger{1, next}); err != nil {
		return err
	}
	r.records = next
	if err := syncDirectory(r.directory); err != nil {
		r.fault = errors.New("namespace journal durability unavailable")
		return r.fault
	}
	return nil
}
func syncDirectory(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func (r *Registry) path(key string) string { return filepath.Join(r.directory, key, "net") }
func (r *Registry) directorySafe(key string) error {
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Dir(r.path(key)), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0777 != 0700 {
		return errors.New("namespace directory changed")
	}
	return nil
}
func namespaceStat(f *os.File) (uint64, uint64, error) {
	kind, err := unix.IoctlRetInt(int(f.Fd()), unix.NS_GET_NSTYPE)
	if err != nil || kind != unix.CLONE_NEWNET {
		return 0, 0, errors.New("not a network namespace")
	}
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return 0, 0, err
	}
	return uint64(st.Dev), st.Ino, nil
}
func (r *Registry) verify(entry record) (*os.File, error) {
	if err := r.directorySafe(entry.Ref.Scope.Key()); err != nil {
		return nil, err
	}
	if entry.Boot != r.boot {
		return nil, errors.New("namespace belongs to a previous boot")
	}
	f, err := os.OpenFile(r.path(entry.Ref.Scope.Key()), os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	dev, ino, err := namespaceStat(f)
	if err != nil || dev != entry.Device || ino != entry.Inode {
		f.Close()
		return nil, errors.New("namespace pin ownership changed")
	}
	return f, nil
}
func (r *Registry) marker(entry record) error {
	if err := r.directorySafe(entry.Ref.Scope.Key()); err != nil {
		return err
	}
	f, err := os.OpenFile(r.path(entry.Ref.Scope.Key()), os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0777 != 0600 || st.Ino != entry.MarkerInode {
		return errors.New("namespace marker replaced")
	}
	b, err := io.ReadAll(io.LimitReader(f, 128))
	if err != nil || string(b) != entry.Marker {
		return errors.New("namespace marker changed")
	}
	return nil
}

// Create is idempotent for a live scope. Only an explicitly recognized reboot
// or a not-yet-published pending create may allocate a replacement namespace.
func (r *Registry) Create(ctx context.Context, scope Scope) (Ref, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Ref{}, errors.New("namespace registry closed")
	}
	if r.fault != nil {
		return Ref{}, r.fault
	}
	if err := scope.Validate(); err != nil {
		return Ref{}, err
	}
	key := scope.Key()
	entry, exists := r.records[key]
	var ns *os.File
	var err error
	recorded := exists
	defer func() {
		// Before the journal commit, only this call's complete private marker
		// may be removed. Never clean up an unknown directory after a crash.
		_, persisted := r.records[key]
		if !recorded && !persisted && entry.MarkerInode != 0 && r.marker(entry) == nil {
			if os.Remove(r.path(key)) == nil {
				_ = os.Remove(filepath.Dir(r.path(key)))
			}
		}
	}()
	if exists {
		if entry.Ref.Scope != scope {
			return Ref{}, errors.New("namespace key collision")
		}
		if entry.Phase == "removing" {
			return Ref{}, errors.New("namespace removal requires completion")
		}
		if f, err := r.verify(entry); err == nil {
			f.Close()
			if entry.Phase == "live" {
				return entry.Ref, nil
			}
			entry.Phase = "live"
			if err = r.save(key, &entry); err != nil {
				return Ref{}, err
			}
			return entry.Ref, nil
		}
		if entry.Phase == "live" && entry.Boot == r.boot {
			return Ref{}, errors.New("live namespace missing or replaced; refusing implicit recreation")
		}
		if err := r.marker(entry); err != nil {
			return Ref{}, err
		}
		if entry.Boot != r.boot {
			entry.Ref.Generation = security.RandomID()
		}
	} else {
		if len(r.records) >= 16 {
			return Ref{}, errors.New("namespace domain limit reached")
		}
		ns, err = seed(ctx)
		if err != nil {
			return Ref{}, err
		}
		defer ns.Close()
		dir := filepath.Dir(r.path(key))
		if err := os.Mkdir(dir, 0700); err != nil {
			return Ref{}, errors.New("namespace directory already exists or unavailable")
		}
		f, err := os.OpenFile(r.path(key), os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return Ref{}, err
		}
		entry = record{Ref: Ref{scope, security.RandomID()}, Marker: security.RandomID()}
		if _, err = f.WriteString(entry.Marker); err == nil {
			err = f.Sync()
		}
		var st unix.Stat_t
		if err == nil {
			err = unix.Fstat(int(f.Fd()), &st)
		}
		f.Close()
		if err != nil {
			return Ref{}, err
		}
		entry.MarkerInode = st.Ino
		if err = syncDirectory(dir); err != nil {
			return Ref{}, err
		}
	}
	if ns == nil {
		ns, err = seed(ctx)
		if err != nil {
			return Ref{}, err
		}
		defer ns.Close()
	}
	entry.Device, entry.Inode, err = namespaceStat(ns)
	if err != nil {
		return Ref{}, err
	}
	entry.Boot = r.boot
	entry.Phase = "pending"
	// Record the exact namespace inode before mounting. A crash after the bind
	// can finish this same create; a foreign inode can never be adopted.
	if err = r.save(key, &entry); err != nil {
		return Ref{}, err
	}
	recorded = true
	if err = unix.Mount(fmt.Sprintf("/proc/self/fd/%d", ns.Fd()), r.path(key), "", unix.MS_BIND, ""); err != nil {
		return Ref{}, err
	}
	verified, err := r.verify(entry)
	if err != nil {
		return Ref{}, err
	}
	verified.Close()
	entry.Phase = "live"
	if err = r.save(key, &entry); err != nil {
		return Ref{}, err
	}
	return entry.Ref, nil
}
func (r *Registry) Namespace(ref Ref) (*os.File, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errors.New("namespace registry closed")
	}
	if r.fault != nil {
		return nil, r.fault
	}
	entry, ok := r.records[ref.Scope.Key()]
	if !ok || entry.Ref != ref || entry.Phase != "live" {
		return nil, errors.New("stale namespace reference")
	}
	return r.verify(entry)
}

// Remove releases only this registry's verified pin and marker. The caller
// must first withdraw its network transactions. It never kills processes or
// deletes an independently held namespace, interface or firewall rule.
func (r *Registry) Remove(ref Ref) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("namespace registry closed")
	}
	if r.fault != nil {
		return r.fault
	}
	key := ref.Scope.Key()
	entry, ok := r.records[key]
	if !ok || entry.Ref != ref {
		return errors.New("stale namespace reference")
	}
	if entry.Phase != "removing" {
		f, err := r.verify(entry)
		if err != nil {
			return err
		}
		f.Close()
		entry.Phase = "removing"
		if err = r.save(key, &entry); err != nil {
			return err
		}
	}
	if f, err := r.verify(entry); err == nil {
		f.Close()
		if err = unix.Unmount(r.path(key), unix.MNT_DETACH); err != nil {
			return err
		}
	}
	if err := r.marker(entry); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err = os.Remove(r.path(key)); err != nil {
		return err
	}
	if err := os.Remove(filepath.Dir(r.path(key))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return r.save(key, nil)
}
