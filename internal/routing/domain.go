// Package routing plans traffic selection. Selectors never grant access.
package routing

import "stunturn/internal/model"

type DomainSelector = model.DomainSelector

func canonicalName(text string) (string, error) { return model.CanonicalDNSName(text) }
func ValidateDomainSelectors(network string, rules []DomainSelector) error {
	return model.ValidateDomainSelectors(network, rules)
}
func MatchDomain(rules []DomainSelector, name string) (model.ResourceRef, bool, error) {
	return model.MatchDomain(rules, name)
}
