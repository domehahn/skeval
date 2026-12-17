package trust_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/trust"
)

func key() ed25519.PublicKey { p, _, _ := ed25519.GenerateKey(rand.Reader); return p }

func TestOneKeyOnePurpose(t *testing.T) {
	k := key()
	b, _ := json.Marshal(map[string]any{"keys": []trust.Entry{
		trust.MakeEntry(k, trust.PurposeRunner, "runner"), trust.MakeEntry(k, trust.PurposeVerifier, "verifier"),
	}})
	if _, err := trust.Parse(b); !errors.Is(err, trust.ErrKeyPurposeOverlap) {
		t.Fatalf("runner and verifier sharing a key must be refused: %v", err)
	}
}

func TestRootsAreStrict(t *testing.T) {
	e := trust.MakeEntry(key(), trust.PurposeRunner, "r")
	bad := e
	bad.KeyID = "sha256:" + string(make([]byte, 0)) + "00"
	for name, entry := range map[string]trust.Entry{
		"fingerprint mismatch": {KeyID: "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000", PublicKey: e.PublicKey, Purpose: e.Purpose, Name: "r"},
		"unknown purpose":      {KeyID: e.KeyID, PublicKey: e.PublicKey, Purpose: "admin", Name: "r"},
		"no name":              {KeyID: e.KeyID, PublicKey: e.PublicKey, Purpose: e.Purpose},
	} {
		b, _ := json.Marshal(map[string]any{"keys": []trust.Entry{entry}})
		if _, err := trust.Parse(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := trust.Parse([]byte(`{"keys":[],"extra":1}`)); err == nil {
		t.Error("unknown member accepted")
	}
}

func TestDSSEPayloadTypeAndKeyBinding(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	env := dsse.Sign(priv, "a/b", []byte("x"))
	trusted := map[string]ed25519.PublicKey{dsse.KeyID(pub): pub}
	if _, _, err := dsse.Verify(env, "a/b", trusted); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dsse.Verify(env, "a/c", trusted); err == nil {
		t.Fatal("another payload type must not verify")
	}
	if _, _, err := dsse.Verify(env, "a/b", map[string]ed25519.PublicKey{}); err == nil {
		t.Fatal("untrusted key accepted")
	}
}

func TestCanonicalIsKeyOrderAndWhitespaceInsensitive(t *testing.T) {
	a, _ := canon.CanonicalBytes([]byte(`{"b":1,  "a":[1,2,{"d":1,"c":2}]}`))
	b, _ := canon.CanonicalBytes([]byte(`{"a":[1,2,{"c":2,"d":1}],"b":1}`))
	if string(a) != string(b) || string(a) != `{"a":[1,2,{"c":2,"d":1}],"b":1}` {
		t.Fatalf("%s %s", a, b)
	}
	if _, err := canon.CanonicalBytes([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("duplicate accepted")
	}
	if _, err := canon.CanonicalBytes([]byte(`{"a":1} x`)); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestSignatureBindsThePayloadType(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub := priv.Public().(ed25519.PublicKey)
	trusted := map[string]ed25519.PublicKey{dsse.KeyID(pub): pub}
	env := dsse.Sign(priv, "application/vnd.skeval.evaluation-authorization.v1+json", []byte("x"))
	env.PayloadType = "application/vnd.skgate.decision.v1+json" // relabel a signed payload as another type
	if _, _, err := dsse.Verify(env, "application/vnd.skgate.decision.v1+json", trusted); err == nil {
		t.Fatal("a payload relabelled as another type must not verify: the signature must cover the type")
	}
}

// The ADP provider service's attestation key is a trust root of its own purpose and may not share a key with another purpose.
func TestModelProviderAttestationPurpose(t *testing.T) {
	if trust.PurposeModelAttestation != "model-provider-attestation" {
		t.Fatal(trust.PurposeModelAttestation)
	}
	for _, other := range []string{trust.PurposeRunner, trust.PurposeVerifier, trust.PurposeAuthorizer, trust.PurposeRuntimeReceipt} {
		k := key()
		b, _ := json.Marshal(map[string]any{"keys": []trust.Entry{trust.MakeEntry(k, trust.PurposeModelAttestation, "adp"), trust.MakeEntry(k, other, "x")}})
		if _, err := trust.Parse(b); !errors.Is(err, trust.ErrKeyPurposeOverlap) {
			t.Fatalf("%s: %v", other, err)
		}
	}
	k := key()
	b, _ := json.Marshal(map[string]any{"keys": []trust.Entry{trust.MakeEntry(k, trust.PurposeModelAttestation, "adp")}})
	r, err := trust.Parse(b)
	if err != nil || len(r.Keys(trust.PurposeModelAttestation)) != 1 || len(r.Keys(trust.PurposeRunner)) != 0 {
		t.Fatalf("%v", err)
	}
}
