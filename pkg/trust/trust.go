// Package trust loads the trust roots: which key may act in which role. A key may hold exactly one purpose.
package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
)

const (
	PurposeAuthorizer     = "evaluation-authorizer"
	PurposeRunner         = "evaluation-runner"
	PurposeVerifier       = "evaluation-verifier"
	PurposeRuntimeReceipt = "runtime-receipt"
	// PurposeModelAttestation is the ADP provider service's own key that signs one attestation per model call (ADP
	// docs/architecture/model-call-attestation.md). It is a production trust root of its own purpose, never shared with another purpose.
	PurposeModelAttestation = "model-provider-attestation"
)

// ErrKeyPurposeOverlap is returned when one key is listed under two purposes.
var ErrKeyPurposeOverlap = errors.New("a key may hold exactly one purpose (separation of duties)")

type Entry struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // base64 raw Ed25519 key
	Purpose   string `json:"purpose"`
	Name      string `json:"name"` // authenticated identity bound to the key
}

type file struct {
	Keys []Entry `json:"keys"`
}

type Roots struct {
	keys  map[string]map[string]ed25519.PublicKey // purpose -> id -> key
	names map[string]string
}

func Parse(raw []byte) (*Roots, error) {
	var f file
	if err := canon.StrictDecode(raw, &f); err != nil {
		return nil, fmt.Errorf("trust roots: %w", err)
	}
	r := &Roots{keys: map[string]map[string]ed25519.PublicKey{}, names: map[string]string{}}
	seen := map[string]string{}
	for _, e := range f.Keys {
		switch e.Purpose {
		case PurposeAuthorizer, PurposeRunner, PurposeVerifier, PurposeRuntimeReceipt, PurposeModelAttestation:
		default:
			return nil, fmt.Errorf("trust roots: unknown purpose %q", e.Purpose)
		}
		b, err := base64.StdEncoding.DecodeString(e.PublicKey)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trust roots: key %q is not a raw Ed25519 public key", e.KeyID)
		}
		pub := ed25519.PublicKey(b)
		if dsse.KeyID(pub) != e.KeyID {
			return nil, fmt.Errorf("trust roots: key_id %q is not the fingerprint of its key", e.KeyID)
		}
		if e.Name == "" {
			return nil, fmt.Errorf("trust roots: key %q has no identity name", e.KeyID)
		}
		if p, dup := seen[e.KeyID]; dup {
			if p != e.Purpose {
				return nil, fmt.Errorf("%w: %s as %s and %s", ErrKeyPurposeOverlap, e.KeyID, p, e.Purpose)
			}
			return nil, fmt.Errorf("trust roots: duplicate key %q", e.KeyID)
		}
		seen[e.KeyID] = e.Purpose
		if r.keys[e.Purpose] == nil {
			r.keys[e.Purpose] = map[string]ed25519.PublicKey{}
		}
		r.keys[e.Purpose][e.KeyID] = pub
		r.names[e.KeyID] = e.Name
	}
	return r, nil
}

func Load(path string) (*Roots, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Keys returns the trusted keys for one purpose.
func (r *Roots) Keys(purpose string) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for k, v := range r.keys[purpose] {
		out[k] = v
	}
	return out
}

// Name returns the identity bound to a key id ("" when unknown).
func (r *Roots) Name(keyID string) string { return r.names[keyID] }

// MakeEntry builds a roots entry for a key (helper for tests and key ceremonies).
func MakeEntry(pub ed25519.PublicKey, purpose, name string) Entry {
	return Entry{KeyID: dsse.KeyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub), Purpose: purpose, Name: name}
}
