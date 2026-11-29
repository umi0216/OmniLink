package cluster

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func TestMemberConfigurationValidation(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := Config{ID: "controller", Network: "configuration-test", Peers: []Peer{{ID: "controller", PublicKey: base64.RawURLEncoding.EncodeToString(public)}}}
	for _, test := range []struct {
		name   string
		change func(*Config)
	}{
		{"missing-self", func(c *Config) { c.ID = "absent" }},
		{"duplicate-id", func(c *Config) { c.Peers = append(c.Peers, c.Peers[0]) }},
		{"no-voter", func(c *Config) { c.Peers[0].Suffrage = "nonvoter" }},
		{"unknown-suffrage", func(c *Config) { c.Peers[0].Suffrage = "leader" }},
		{"unknown-preference", func(c *Config) { c.LeaderPreference = []string{"absent"} }},
		{"invalid-pin", func(c *Config) {
			c.Peers[0].URL = "https://controller.example.com"
			c.Peers[0].Pin = strings.Repeat("z", 64)
		}},
		{"insecure-discovery", func(c *Config) {
			c.Coordinators = []Endpoint{{URL: "http://coordinator.example.com", Pin: strings.Repeat("0", 64)}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := cloneConfig(base)
			test.change(&c)
			s, err := newClusterStreams(context.Background(), c, key)
			if err == nil {
				s.Close()
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	if s, err := newClusterStreams(context.Background(), base, nil); err == nil {
		s.Close()
		t.Fatal("missing private key accepted")
	}
	// Coordinator discovery is not limited to voting members.
	c := cloneConfig(base)
	c.Coordinators = []Endpoint{{URL: "https://discovery.example.com", Pin: strings.Repeat("0", 64)}}
	s, err := newClusterStreams(context.Background(), c, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c.Peers[0].ID = "mutated"
	c.Coordinators[0].URL = "https://mutated.example.com"
	if _, ok := s.peer("controller"); !ok {
		t.Fatal("caller mutated trusted membership")
	}
	if s.config.Coordinators[0].URL != "https://discovery.example.com" {
		t.Fatal("caller mutated discovery config")
	}
}

func TestExplicitEmptyDiscoveryAndPreferencePreserved(t *testing.T) {
	c := Config{Coordinators: []Endpoint{}, LeaderPreference: []string{}}
	copy := cloneConfig(c)
	if copy.Coordinators == nil || copy.LeaderPreference == nil {
		t.Fatal("explicit empty policy became legacy default")
	}
	copy = cloneConfig(Config{})
	if copy.Coordinators != nil || copy.LeaderPreference != nil {
		t.Fatal("legacy defaults became explicit empty policy")
	}
}
