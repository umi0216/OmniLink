package model

import (
	"errors"
	"slices"
)

// PacketPaths are authority-approved ordered transit paths. They do not assign
// address ownership to transit nodes, or authorize traffic outside the Grant.
// The first and last entries are the original consumer and service provider.
func ValidatePacketPaths(paths [][]string, consumer, provider string) error {
	if len(paths) > 4 {
		return errors.New("maximum four packet paths")
	}
	seen := map[string]bool{}
	for _, path := range paths {
		if len(path) < 3 || len(path) > 8 || path[0] != consumer || path[len(path)-1] != provider {
			return errors.New("packet path requires endpoints and 1–6 transit nodes")
		}
		for i, node := range path {
			if node == "" || len(node) > 100 || slices.Contains(path[:i], node) {
				return errors.New("packet path contains invalid identity or loop")
			}
		}
		id := Digest(path)
		if seen[id] {
			return errors.New("duplicate packet path")
		}
		seen[id] = true
	}
	return nil
}
func PacketPath(g AccessGrant, id string) ([]string, error) {
	if id == "" || ValidatePacketPaths(g.PacketPaths, g.Consumer, g.Provider) != nil {
		return nil, errors.New("authorized packet path required")
	}
	for _, p := range g.PacketPaths {
		if Digest(p) == id {
			return slices.Clone(p), nil
		}
	}
	return nil, errors.New("packet path not authorized by grant")
}
func PacketParticipant(g AccessGrant, node string) bool {
	if node == g.Consumer || node == g.Provider {
		return true
	}
	for _, path := range g.PacketPaths {
		if slices.Contains(path, node) {
			return true
		}
	}
	return false
}
