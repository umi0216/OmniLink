// Package certificates owns TLS material and its use contracts. It has no
// dependency on Raft, DNS vendors, listeners or operating-system privileges.
package certificates

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"time"

	"stunturn/internal/model"
)

type Asset struct {
	Ref      model.ResourceRef `json:"ref"`
	Owner    string            `json:"owner"`
	OwnerKey []byte            `json:"owner_key"`
	Name     string            `json:"name"`
	Kind     string            `json:"kind"` // bundle or issuer
	Domains  []string          `json:"domains"`
	Enabled  bool              `json:"enabled"`
}

type Grant struct {
	Ref             model.ResourceRef `json:"ref"`
	Asset           model.ResourceRef `json:"asset"`
	Consumer        string            `json:"consumer"`
	ConsumerKey     []byte            `json:"consumer_key"`
	Domains         []string          `json:"domains"`
	Usages          []string          `json:"usages"`
	SharePrivateKey bool              `json:"share_private_key"`
	ExpiresAt       time.Time         `json:"expires_at"`
	Enabled         bool              `json:"enabled"`
}

// Selection references a stable asset ID; renewed material has a separate
// digest. Empty Asset means automatic matching within current permissions.
type Selection struct {
	Asset  string `json:"asset,omitempty"`
	Domain string `json:"domain"`
	Usage  string `json:"usage"`
}

func ValidDomain(s string) bool {
	return s == strings.ToLower(s) && model.ValidDomain(strings.TrimPrefix(s, "*."))
}

func Covers(pattern, name string) bool {
	if pattern == name {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") || strings.HasPrefix(name, "*.") {
		return false
	}
	suffix := pattern[1:]
	return strings.HasSuffix(name, suffix) && !strings.Contains(strings.TrimSuffix(name, suffix), ".") && len(name) > len(suffix)
}

func DomainsValid(domains []string) bool {
	if len(domains) == 0 || len(domains) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, d := range domains {
		if !ValidDomain(d) || seen[d] {
			return false
		}
		seen[d] = true
	}
	return true
}

func Within(scope, names []string) bool {
	for _, n := range names {
		if !slices.ContainsFunc(scope, func(p string) bool { return Covers(p, n) }) {
			return false
		}
	}
	return len(names) > 0
}

func (a Asset) Validate() error {
	if a.Owner == "" || len(a.OwnerKey) != ed25519.PublicKeySize || a.Name == "" || len(a.Name) > 100 || (a.Kind != "bundle" && a.Kind != "issuer") || !DomainsValid(a.Domains) {
		return errors.New("invalid certificate asset")
	}
	return nil
}

func (g Grant) Validate(a Asset) error {
	if g.Asset != a.Ref || g.Ref.Network != a.Ref.Network || g.Consumer == "" || len(g.ConsumerKey) != ed25519.PublicKeySize || !DomainsValid(g.Domains) || !Within(a.Domains, g.Domains) || g.ExpiresAt.IsZero() || len(g.Usages) == 0 || len(g.Usages) > 3 || g.SharePrivateKey != (a.Kind == "bundle") {
		return errors.New("certificate grant exceeds asset or lacks explicit key-sharing consent")
	}
	if a.Kind == "bundle" && (len(g.Domains) != len(a.Domains) || !Within(g.Domains, a.Domains)) {
		return errors.New("a shared private key covers every SAN of its certificate")
	}
	seen := map[string]bool{}
	for _, u := range g.Usages {
		if (u != "panel" && u != "ingress" && u != "proxy") || seen[u] {
			return errors.New("invalid certificate usage")
		}
		seen[u] = true
	}
	return nil
}

func (g Grant) Allows(a Asset, consumer, usage, domain string, now time.Time) bool {
	return a.Enabled && g.Enabled && g.Validate(a) == nil && g.Consumer == consumer && now.Before(g.ExpiresAt) && slices.Contains(g.Usages, usage) && Within(g.Domains, []string{domain})
}
