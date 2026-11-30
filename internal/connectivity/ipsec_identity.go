package connectivity

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"golang.org/x/crypto/hkdf"
	"io"
	"slices"
)

// IPsecSecret binds ephemeral IKE credentials to the authenticated peer keys and
// exact negotiated execution. Domain separation forbids cross-protocol reuse.
func IPsecSecret(key *Key, remote, execution string) (string, error) {
	if key == nil || key.private == nil || execution == "" || len(execution) > 1024 || len(remote) != 64 {
		return "", errors.New("IPsec identity and execution context required")
	}
	b, err := hex.DecodeString(remote)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid IPsec peer key")
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return "", err
	}
	shared, err := key.private.ECDH(pub)
	if err != nil {
		return "", err
	}
	defer clear(shared)
	keys := []string{key.Public(), remote}
	slices.Sort(keys)
	info := "omnilink-ipsec-v1\x00" + execution + "\x00" + keys[0] + "\x00" + keys[1]
	secret := make([]byte, 32)
	defer clear(secret)
	if _, err = io.ReadFull(hkdf.New(sha256.New, shared, nil, []byte(info)), secret); err != nil {
		return "", err
	}
	return hex.EncodeToString(secret), nil
}
