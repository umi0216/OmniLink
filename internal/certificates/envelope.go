package certificates

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"stunturn/internal/model"
)

type Request struct {
	Grant     model.ResourceRef `json:"grant"`
	Consumer  string            `json:"consumer"`
	Usage     string            `json:"usage"`
	Domain    string            `json:"domain"`
	CSR       string            `json:"csr,omitempty"`
	Recipient []byte            `json:"recipient"`
	Nonce     []byte            `json:"nonce"`
	At        time.Time         `json:"at"`
	Signature []byte            `json:"signature"`
}

func (r Request) message() []byte {
	r.Signature = nil
	b, _ := json.Marshal(r)
	return append([]byte("omnilink-certificate-request-v1\x00"), b...)
}

func (r *Request) Sign(identity ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	key, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	r.Recipient = key.PublicKey().Bytes()
	r.Nonce = make([]byte, 32)
	if _, e = rand.Read(r.Nonce); e != nil {
		return nil, e
	}
	r.At = time.Now().UTC()
	r.Signature = ed25519.Sign(identity, r.message())
	return key, nil
}

func (r Request) Verify(g Grant, a Asset, now time.Time) error {
	if !g.Allows(a, r.Consumer, r.Usage, r.Domain, now) || r.Grant != g.Ref || len(r.Recipient) != 32 || len(r.Nonce) != 32 || r.At.Before(now.Add(-2*time.Minute)) || r.At.After(now.Add(30*time.Second)) || !ed25519.Verify(g.ConsumerKey, r.message(), r.Signature) {
		return errors.New("certificate request signature, authorization or freshness rejected")
	}
	if a.Kind == "bundle" && r.CSR != "" {
		return errors.New("bundle request cannot carry a CSR")
	}
	if a.Kind == "issuer" {
		names, e := CSRNames(r.CSR)
		if e != nil || len(names) != 1 || names[0] != r.Domain {
			return errors.New("CSR does not match authorized binding")
		}
	}
	return nil
}

type Envelope struct {
	Sender     []byte `json:"sender"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
	Signature  []byte `json:"signature"`
}

func envelopeAEAD(secret, context []byte) (cipher.AEAD, error) {
	h := sha256.New()
	h.Write([]byte("omnilink-certificate-envelope-v1\x00"))
	h.Write(secret)
	h.Write(context)
	b, e := aes.NewCipher(h.Sum(nil))
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func Seal(r Request, plaintext []byte, owner ed25519.PrivateKey) (Envelope, error) {
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return Envelope{}, e
	}
	pub, e := ecdh.X25519().NewPublicKey(r.Recipient)
	if e != nil {
		return Envelope{}, e
	}
	shared, e := k.ECDH(pub)
	if e != nil {
		return Envelope{}, e
	}
	ctx := r.message()
	a, e := envelopeAEAD(shared, ctx)
	if e != nil {
		return Envelope{}, e
	}
	nonce := make([]byte, a.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return Envelope{}, e
	}
	out := Envelope{Sender: k.PublicKey().Bytes(), Nonce: nonce, Ciphertext: a.Seal(nil, nonce, plaintext, ctx)}
	out.Signature = ed25519.Sign(owner, out.message(ctx))
	return out, nil
}
func (e Envelope) message(ctx []byte) []byte {
	e.Signature = nil
	b, _ := json.Marshal(e)
	return append(append([]byte("omnilink-certificate-response-v1\x00"), ctx...), b...)
}
func Open(r Request, k *ecdh.PrivateKey, env Envelope, owner ed25519.PublicKey) ([]byte, error) {
	if !ed25519.Verify(owner, env.message(r.message()), env.Signature) {
		return nil, errors.New("certificate owner signature rejected")
	}
	if len(env.Ciphertext) > 192<<10 {
		return nil, errors.New("certificate envelope too large")
	}
	pub, e := ecdh.X25519().NewPublicKey(env.Sender)
	if e != nil {
		return nil, e
	}
	shared, e := k.ECDH(pub)
	if e != nil {
		return nil, e
	}
	ctx := r.message()
	a, e := envelopeAEAD(shared, ctx)
	if e != nil {
		return nil, e
	}
	if len(env.Nonce) != a.NonceSize() {
		return nil, errors.New("invalid envelope nonce")
	}
	return a.Open(nil, env.Nonce, env.Ciphertext, ctx)
}
