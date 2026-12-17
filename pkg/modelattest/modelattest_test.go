package modelattest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/modelattest"
)

func TestNonceDerivation(t *testing.T) {
	auth := "sha256:" + strings.Repeat("0f", 32)
	for _, n := range []int{0, 1, 10, 12345} {
		var b []byte
		b = append(b, "skeval-model-call-v1"...)
		b = append(b, 0)
		b = append(b, auth...)
		b = append(b, 0)
		b = append(b, strconv.Itoa(n)...)
		s := sha256.Sum256(b)
		if got, want := modelattest.Nonce(auth, n), hex.EncodeToString(s[:]); got != want {
			t.Fatalf("n=%d: %s want %s", n, got, want)
		}
	}
	if modelattest.Nonce(auth, 0) == modelattest.Nonce(auth, 1) || modelattest.Nonce(auth, 0) == modelattest.Nonce("sha256:"+strings.Repeat("1f", 32), 0) {
		t.Fatal("nonces must differ per call and per authorization")
	}
}

func valid() modelattest.Payload {
	h := strings.Repeat("a", 64)
	return modelattest.Payload{Schema: 1, Kind: "adp-model-call", Provider: "scaleway", Adapter: "scaleway", Host: "api.scaleway.ai", Project: "",
		ModelRef: "scaleway/m", Model: "m", RegistryDigest: h, Nonce: h, RequestSHA256: h, OutputSHA256: h, InputTokens: 1, OutputTokens: 0,
		IssuedAt: "2026-12-17T10:00:00Z"}
}

func TestParsePayload(t *testing.T) {
	canonOf := func(p modelattest.Payload) []byte { b, _ := canon.Canonical(p); return b }
	cases := []struct {
		name string
		raw  func() []byte
		ok   bool
	}{
		{"valid", func() []byte { return canonOf(valid()) }, true},
		{"not canonical", func() []byte { b := canonOf(valid()); return append([]byte(" "), b...) }, false},
		{"missing member", func() []byte { return []byte(strings.Replace(string(canonOf(valid())), `"project":"",`, "", 1)) }, false},
		{"extra member", func() []byte { return []byte(strings.Replace(string(canonOf(valid())), `{`, `{"aaa":1,`, 1)) }, false},
		{"wrong kind", func() []byte { p := valid(); p.Kind = "other"; return canonOf(p) }, false},
		{"wrong schema", func() []byte { p := valid(); p.Schema = 2; return canonOf(p) }, false},
		{"bad nonce", func() []byte { p := valid(); p.Nonce = "sha256:" + p.Nonce[7:]; return canonOf(p) }, false},
		{"uppercase hex", func() []byte { p := valid(); p.OutputSHA256 = strings.Repeat("A", 64); return canonOf(p) }, false},
		{"negative tokens", func() []byte { p := valid(); p.InputTokens = -1; return canonOf(p) }, false},
		{"issued_at with fraction", func() []byte { p := valid(); p.IssuedAt = "2026-12-17T10:00:00.5Z"; return canonOf(p) }, false},
		{"issued_at with offset", func() []byte { p := valid(); p.IssuedAt = "2026-12-17T10:00:00+01:00"; return canonOf(p) }, false},
		{"empty host", func() []byte { p := valid(); p.Host = ""; return canonOf(p) }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := modelattest.ParsePayload(c.raw())
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
}

func TestOpenChecksPayloadType(t *testing.T) {
	env := dsse.Envelope{PayloadType: "application/vnd.other+json", Payload: "", Signatures: nil}
	if _, err := modelattest.Open(env); err == nil {
		t.Fatal("another payload type must not parse")
	}
	env = dsse.Envelope{PayloadType: modelattest.PayloadType, Payload: "!!"}
	if _, err := modelattest.Open(env); err == nil {
		t.Fatal("bad base64 must not parse")
	}
}
