// Package dsse implements DSSE envelopes with Ed25519 over PAE, compatible with skgate docs/DSSE.md.
package dsse

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// KeyID is sha256:<hex of the raw public key>.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(s[:])
}

// PAE is the DSSE pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

func Sign(priv ed25519.PrivateKey, payloadType string, payload []byte) Envelope {
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, PAE(payloadType, payload))
	return Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: KeyID(pub), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
}

// Verify checks that env has exactly the expected payload type (checked BEFORE anything else, so a payload of another type never verifies as
// this one) and exactly one signature by a key in trusted. It returns the raw payload bytes and the signing key id.
func Verify(env Envelope, wantType string, trusted map[string]ed25519.PublicKey) ([]byte, string, error) {
	if env.PayloadType != wantType {
		return nil, "", fmt.Errorf("payloadType %q, want %q", env.PayloadType, wantType)
	}
	if len(env.Signatures) != 1 {
		return nil, "", errors.New("exactly one signature required")
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, "", fmt.Errorf("payload encoding: %w", err)
	}
	s := env.Signatures[0]
	pub, ok := trusted[s.KeyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("signing key %q is not trusted for this purpose", s.KeyID)
	}
	if KeyID(pub) != s.KeyID {
		return nil, "", errors.New("trusted key id does not match key material")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, "", errors.New("malformed signature")
	}
	if !ed25519.Verify(pub, PAE(wantType, payload), sig) {
		return nil, "", errors.New("signature verification failed")
	}
	return payload, s.KeyID, nil
}

// Signer signs a DSSE PAE with an Ed25519 key it may keep elsewhere (pkg/transit keeps it in OpenBao/Vault Transit). SignMessage returns the
// raw 64-byte Ed25519 signature of msg; an implementation MUST verify it under Public() before returning it.
type Signer interface {
	Public() ed25519.PublicKey
	SignMessage(msg []byte) ([]byte, error)
}

// KeySigner is a Signer over an in-process private key (a key file).
type KeySigner struct{ Key ed25519.PrivateKey }

func (k KeySigner) Public() ed25519.PublicKey { return k.Key.Public().(ed25519.PublicKey) }
func (k KeySigner) SignMessage(msg []byte) ([]byte, error) {
	if len(k.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("malformed ed25519 private key")
	}
	return ed25519.Sign(k.Key, msg), nil
}

// SignWith signs payload with s. The signature is checked under s.Public() before the envelope is returned.
func SignWith(s Signer, payloadType string, payload []byte) (Envelope, error) {
	pub := s.Public()
	if len(pub) != ed25519.PublicKeySize {
		return Envelope{}, errors.New("signer has no ed25519 public key")
	}
	pae := PAE(payloadType, payload)
	sig, err := s.SignMessage(pae)
	if err != nil {
		return Envelope{}, err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, pae, sig) {
		return Envelope{}, errors.New("the signer returned a signature that does not verify under its public key")
	}
	return Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: KeyID(pub), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}
