// Package routing plans traffic selection. A selector does not grant access:
// every executor must still enforce the current ServiceDefinition and Grant.
package routing

import (
	"errors"
	"strings"

	"stunturn/internal/model"
)

type DomainSelector struct {
	Pattern string            `json:"pattern"`
	Binding model.ResourceRef `json:"binding"`
}

func canonicalName(text string) (string, error) {
	text = strings.TrimSuffix(text, ".")
	if len(text) == 0 || len(text) > 253 {
		return "", errors.New("invalid domain length")
	}
	for _, label := range strings.Split(text, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid domain label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", errors.New("domain requires ASCII/punycode labels")
			}
		}
	}
	return strings.ToLower(text), nil
}

func patternParts(pattern string) (string, bool, error) {
	wild := strings.HasPrefix(pattern, "*.")
	base, err := canonicalName(strings.TrimPrefix(pattern, "*."))
	want := base
	if wild {
		want = "*." + base
	}
	if err != nil || pattern != want {
		return "", false, errors.New("domain pattern must be canonical, with optional leading *.")
	}
	return base, wild, nil
}
func domainMatches(pattern, name string) bool {
	base, wild, err := patternParts(pattern)
	if err != nil {
		return false
	}
	if wild {
		return strings.HasSuffix(name, "."+base)
	}
	return name == base
}
func patternsOverlap(a, b string) bool {
	x, xw, _ := patternParts(a)
	y, yw, _ := patternParts(b)
	if !xw && !yw {
		return x == y
	}
	if xw && yw {
		return x == y || strings.HasSuffix(x, "."+y) || strings.HasSuffix(y, "."+x)
	}
	if xw {
		return domainMatches(a, y)
	}
	return domainMatches(b, x)
}

func ValidateDomainSelectors(network string, rules []DomainSelector) error {
	if network == "" || len(rules) == 0 || len(rules) > 64 {
		return errors.New("invalid domain selector count or network")
	}
	for i, r := range rules {
		if _, _, err := patternParts(r.Pattern); err != nil {
			return err
		}
		if r.Binding.Network != network || r.Binding.ID == "" || r.Binding.Revision == "" || len(r.Binding.ID) > 128 || len(r.Binding.Revision) > 128 {
			return errors.New("domain route requires an exact local binding revision")
		}
		for _, previous := range rules[:i] {
			if previous.Pattern == r.Pattern {
				return errors.New("duplicate domain selector")
			}
			if previous.Binding != r.Binding && patternsOverlap(previous.Pattern, r.Pattern) {
				return errors.New("overlapping domains select different bindings")
			}
		}
	}
	return nil
}

func MatchDomain(rules []DomainSelector, name string) (model.ResourceRef, bool, error) {
	name, err := canonicalName(name)
	if err != nil {
		return model.ResourceRef{}, false, err
	}
	var binding model.ResourceRef
	found := false
	for _, r := range rules {
		if !domainMatches(r.Pattern, name) {
			continue
		}
		if found && binding != r.Binding {
			return binding, false, errors.New("ambiguous domain routing")
		}
		binding, found = r.Binding, true
	}
	return binding, found, nil
}
