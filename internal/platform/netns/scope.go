// Package netns owns persistent Linux network namespace pins. It is a platform
// primitive for Network Manager, not a protocol or an authority source.
package netns

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Scope struct {
	Network string `json:"network"`
	Node    string `json:"node"`
	Domain  string `json:"domain"`
}

func (s Scope) Validate() error {
	for _, v := range []string{s.Network, s.Node, s.Domain} {
		if v == "" || len(v) > 128 || !utf8.ValidString(v) || strings.TrimSpace(v) != v || strings.ContainsFunc(v, unicode.IsControl) {
			return errors.New("invalid network namespace scope")
		}
	}
	return nil
}
func (s Scope) Key() string {
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type Ref struct {
	Scope      Scope  `json:"scope"`
	Generation string `json:"generation"`
}

func (r Ref) Validate() error {
	if err := r.Scope.Validate(); err != nil {
		return err
	}
	if !validToken(r.Generation) {
		return errors.New("invalid network namespace generation")
	}
	return nil
}

func validToken(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 24 && strings.ToLower(s) == s
}
