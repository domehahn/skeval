// Package modelattest implements the skeval side of the model-call attestation contract (ADP docs/architecture/model-call-attestation.md):
// the per-call nonce the runner derives, the strict parse of the attestation payload the ADP provider service signs, and the record binding the
// runner builds from the attested calls. The runner uses it at run time (without trust roots: it cannot be fooled into recording a call whose
// attestation does not parse, names another nonce or another output); the verifier checks the signatures against the model-provider-attestation
// trust roots.
package modelattest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/record"
)

const (
	// PayloadType is the DSSE payload type of one model-call attestation.
	PayloadType = "application/vnd.adp.model-call.v1+json"
	// Kind is the payload kind and the record binding kind.
	Kind = "adp-model-call"
	// Schema is the payload schema number.
	Schema = 1
	// NonceDomain separates the nonce derivation from every other sha256 use.
	NonceDomain = "skeval-model-call-v1"
)

// Payload is the attested statement about one model call. Every member is required; no other member is allowed.
type Payload struct {
	Schema         int    `json:"schema"`
	Kind           string `json:"kind"`
	Provider       string `json:"provider"`
	Adapter        string `json:"adapter"`
	Host           string `json:"host"`
	Project        string `json:"project"`
	ModelRef       string `json:"model_ref"`
	Model          string `json:"model"`
	RegistryDigest string `json:"registry_digest"`
	Nonce          string `json:"nonce"`
	RequestSHA256  string `json:"request_sha256"`
	OutputSHA256   string `json:"output_sha256"`
	InputTokens    int    `json:"input_tokens"`
	OutputTokens   int    `json:"output_tokens"`
	IssuedAt       string `json:"issued_at"`
}

var members = []string{"schema", "kind", "provider", "adapter", "host", "project", "model_ref", "model", "registry_digest", "nonce",
	"request_sha256", "output_sha256", "input_tokens", "output_tokens", "issued_at"}

// Nonce is the nonce of the n-th model call (n counted from 0 over the whole run) of the run authorized by authorizationDigest:
// hex(sha256("skeval-model-call-v1" 0x00 <authorization digest> 0x00 <decimal n>)).
func Nonce(authorizationDigest string, n int) string {
	h := sha256.New()
	h.Write([]byte(NonceDomain))
	h.Write([]byte{0})
	h.Write([]byte(authorizationDigest))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(n)))
	return hex.EncodeToString(h.Sum(nil))
}

// OutputSHA256 is the hex sha256 of the UTF-8 output string.
func OutputSHA256(output string) string {
	s := sha256.Sum256([]byte(output))
	return hex.EncodeToString(s[:])
}

func hex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ParsePayload parses raw payload bytes strictly: canonical JSON, exactly the contract's members, well-formed values.
func ParsePayload(raw []byte) (*Payload, error) {
	if c, err := canon.CanonicalBytes(raw); err != nil || !bytes.Equal(c, raw) {
		return nil, errors.New("attestation payload is not canonical JSON")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("attestation payload: %w", err)
	}
	if len(m) != len(members) {
		return nil, fmt.Errorf("attestation payload has %d members, want exactly %d", len(m), len(members))
	}
	for _, k := range members {
		if _, ok := m[k]; !ok {
			return nil, fmt.Errorf("attestation payload lacks %q", k)
		}
	}
	var p Payload
	if err := canon.StrictDecode(raw, &p); err != nil {
		return nil, fmt.Errorf("attestation payload: %w", err)
	}
	switch {
	case p.Schema != Schema || p.Kind != Kind:
		return nil, fmt.Errorf("attestation payload schema %d kind %q", p.Schema, p.Kind)
	case p.Provider == "" || p.Adapter == "" || p.Host == "" || p.ModelRef == "" || p.Model == "":
		return nil, errors.New("attestation payload lacks provider, adapter, host, model_ref or model")
	case !hex64(p.RegistryDigest) || !hex64(p.Nonce) || !hex64(p.RequestSHA256) || !hex64(p.OutputSHA256):
		return nil, errors.New("attestation payload registry_digest, nonce, request_sha256 and output_sha256 must be 64 lowercase hex")
	case p.InputTokens < 0 || p.OutputTokens < 0:
		return nil, errors.New("attestation payload token counts must be >= 0")
	}
	if t, err := time.Parse("2006-01-02T15:04:05Z", p.IssuedAt); err != nil || t.UTC().Format("2006-01-02T15:04:05Z") != p.IssuedAt {
		return nil, errors.New("attestation payload issued_at must be RFC 3339 UTC with seconds precision and Z")
	}
	return &p, nil
}

// Open parses an attestation envelope WITHOUT checking its signature (the runner's run-time check; the verifier uses dsse.Verify first).
func Open(env dsse.Envelope) (*Payload, error) {
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("attestation payloadType %q, want %q", env.PayloadType, PayloadType)
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("attestation payload encoding: %w", err)
	}
	return ParsePayload(raw)
}

// SameProvider reports whether the payload names the binding's provider configuration.
func SameProvider(p *Payload, b *record.ModelBinding) bool {
	return p.Provider == b.Provider && p.Host == b.Host && p.Project == b.Project && p.ModelRef == b.ModelRef && p.Model == b.Model &&
		p.RegistryDigest == b.RegistryDigest
}

// NewBinding starts a record binding from the first attested call.
func NewBinding(p *Payload) *record.ModelBinding {
	return &record.ModelBinding{Kind: Kind, Provider: p.Provider, Host: p.Host, Project: p.Project, ModelRef: p.ModelRef, Model: p.Model,
		RegistryDigest: p.RegistryDigest, Calls: []record.ModelCall{}}
}

// Verify checks a record's binding: every attestation is signed by a trusted model-provider-attestation key; its payload equals the binding and
// call fields; the nonce is the derivation for the call's seq under authorizationDigest; seqs are 0..len-1; the number of calls equals the
// record's model requests and the token sums equal its usage. It returns the Verified Evaluation summary of the binding.
func Verify(m *record.Model, authorizationDigest string, trusted map[string]ed25519.PublicKey) (*record.VerifiedModelBinding, error) {
	b := m.Binding
	if b == nil {
		return nil, errors.New("no model binding")
	}
	if b.Kind != Kind {
		return nil, fmt.Errorf("model binding kind %q", b.Kind)
	}
	var un record.UnansweredRequests
	if m.Unanswered != nil {
		un = *m.Unanswered
		if un.Requests < 1 || un.InputTokens < 0 || un.OutputTokens < 0 {
			return nil, errors.New("model binding: malformed unanswered requests")
		}
	}
	if len(b.Calls) == 0 || len(b.Calls)+un.Requests != m.Requests {
		return nil, fmt.Errorf("model binding has %d attested calls and %d unanswered requests, the record measured %d model requests", len(b.Calls), un.Requests, m.Requests)
	}
	var in, out int
	keys := map[string]bool{}
	envs := make([]dsse.Envelope, 0, len(b.Calls))
	for i, c := range b.Calls {
		if c.Seq != i {
			return nil, fmt.Errorf("model call %d has seq %d", i, c.Seq)
		}
		raw, keyID, err := dsse.Verify(c.Attestation, PayloadType, trusted)
		if err != nil {
			return nil, fmt.Errorf("model call %d attestation: %v", i, err)
		}
		p, err := ParsePayload(raw)
		if err != nil {
			return nil, fmt.Errorf("model call %d: %v", i, err)
		}
		if !SameProvider(p, b) {
			return nil, fmt.Errorf("model call %d attestation names another provider configuration than the binding", i)
		}
		if want := Nonce(authorizationDigest, c.Seq); c.Nonce != want || p.Nonce != want {
			return nil, fmt.Errorf("model call %d nonce is not the one derived from the record's authorization", i)
		}
		if p.OutputSHA256 != c.OutputSHA256 || p.InputTokens != c.InputTokens || p.OutputTokens != c.OutputTokens {
			return nil, fmt.Errorf("model call %d fields differ from its attestation", i)
		}
		in += c.InputTokens
		out += c.OutputTokens
		keys[keyID] = true
		envs = append(envs, c.Attestation)
	}
	if in+un.InputTokens != m.InputTokens || out+un.OutputTokens != m.OutputTokens {
		return nil, fmt.Errorf("attested token usage %d/%d plus unanswered %d/%d differs from the recorded usage %d/%d", in, out, un.InputTokens, un.OutputTokens,
			m.InputTokens, m.OutputTokens)
	}
	ids := make([]string, 0, len(keys))
	for k := range keys {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	d, err := canon.DigestOf(envs)
	if err != nil {
		return nil, err
	}
	return &record.VerifiedModelBinding{Kind: b.Kind, Provider: b.Provider, Host: b.Host, Project: b.Project, ModelRef: b.ModelRef, Model: b.Model,
		RegistryDigest: b.RegistryDigest, Calls: len(b.Calls), AttestationKeyIDs: ids, AttestationsDigest: d}, nil
}
