// Package budget shares resource accounting across independent executors. It
// knows no IP, stream conversion, protocol, or operating-system configuration.
package budget

import (
	"errors"
	"stunturn/internal/model"
	"sync"
)

type Pool struct {
	mu     sync.Mutex
	limits model.ResourceLimits
	total  int
	used   map[model.Payload]int
}

func New(l model.ResourceLimits) *Pool {
	copyLimits := model.ResourceLimits{Sessions: l.Sessions, ByPayload: map[model.Payload]int{}}
	for k, v := range l.ByPayload {
		copyLimits.ByPayload[k] = v
	}
	return &Pool{limits: copyLimits, used: map[model.Payload]int{}}
}
func (p *Pool) Acquire(kind model.Payload) (func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	max, ok := p.limits.ByPayload[kind]
	if !ok || max <= 0 || p.limits.Sessions <= 0 || p.total >= p.limits.Sessions || p.used[kind] >= max {
		return nil, errors.New("resource budget exhausted or unsupported")
	}
	p.total++
	p.used[kind]++
	var once sync.Once
	return func() { once.Do(func() { p.mu.Lock(); defer p.mu.Unlock(); p.total--; p.used[kind]-- }) }, nil
}

// Acquirer composes accounting without coupling independent data executors.
type Acquirer interface {
	Acquire(model.Payload) (func(), error)
}
type Group []Acquirer

func (g Group) Acquire(kind model.Payload) (func(), error) {
	releases := []func(){}
	var once sync.Once
	release := func() {
		once.Do(func() {
			for i := len(releases) - 1; i >= 0; i-- {
				releases[i]()
			}
		})
	}
	for _, p := range g {
		r, err := p.Acquire(kind)
		if err != nil {
			release()
			return nil, err
		}
		releases = append(releases, r)
	}
	if len(releases) == 0 {
		return nil, errors.New("missing resource budget")
	}
	return release, nil
}
