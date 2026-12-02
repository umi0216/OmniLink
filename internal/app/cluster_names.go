package app

import (
	"crypto/ed25519"
	"encoding/base64"

	"stunturn/internal/cluster"
)

// Display metadata is joined by authenticated public key, never by a name or
// by coincidentally equal device/member IDs. Consensus and authorization retain
// the full immutable member ID. Missing/ambiguous names fall back to that ID.
func namedClusterStatus(status map[string]any, local *ClientManager, store *StateStore) map[string]any {
	members, ok := status["members"].([]cluster.Member)
	if !ok {
		return status
	}
	names := map[string]string{}
	ambiguous := map[string]bool{}
	if store != nil {
		for _, n := range store.snapshot().Nodes {
			if n.PublicKey == "" || n.Name == "" {
				continue
			}
			if previous, exists := names[n.PublicKey]; exists && previous != n.Name {
				ambiguous[n.PublicKey] = true
			}
			names[n.PublicKey] = n.Name
		}
	}
	localKey, localName, localID := "", "", ""
	if local != nil {
		identity := local.snapshot()
		if len(identity.IdentityKey) == ed25519.PrivateKeySize {
			localKey = base64.RawURLEncoding.EncodeToString(ed25519.PrivateKey(identity.IdentityKey).Public().(ed25519.PublicKey))
			localName = identity.Name
			localID = local.raftMemberID
		}
	}
	labels := map[string]string{}
	for _, m := range members {
		if !ambiguous[m.PublicKey] && names[m.PublicKey] != "" {
			labels[m.ID] = names[m.PublicKey]
		}
		if m.ID == localID && m.PublicKey == localKey && localName != "" {
			labels[m.ID] = localName
		}
	}
	status["member_names"] = labels
	return status
}
