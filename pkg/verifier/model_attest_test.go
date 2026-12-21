package verifier_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/modelattest"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/spec"
)

// newAttestedFixture runs a two-call agent case against the attesting test double of ADP's provider service.
func newAttestedFixture(t *testing.T) *agentFixture {
	s := testkit.AgentSpec("spec-author", testkit.AgentCase("agent-functional", spec.CatFunctional, "", "twice",
		spec.Assertion{ID: "files", Kind: "files_written_equal", Strs: []string{"out/answer.txt"}}))
	k := testkit.NewKeys()
	pkg := testkit.DirPackage(t, testkit.Files(""))
	cfg := testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(5)), nil)
	cfg.Provider = testkit.AttestingProvider(t, k.Attestor, "the summary", nil, nil)
	rec, env, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Model.Binding == nil || len(rec.Model.Binding.Calls) != 2 || rec.Model.Requests != 2 {
		t.Fatalf("fixture binding %+v requests %d", rec.Model.Binding, rec.Model.Requests)
	}
	return &agentFixture{k: k, s: s, pkg: pkg, env: *env}
}

func payloadOf(t *testing.T, e dsse.Envelope) modelattest.Payload {
	raw, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var p modelattest.Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// reattest re-signs call i's attestation after mut changed its payload.
func reattest(t *testing.T, r *record.Record, i int, key ed25519.PrivateKey, mut func(*modelattest.Payload)) {
	p := payloadOf(t, r.Model.Binding.Calls[i].Attestation)
	mut(&p)
	r.Model.Binding.Calls[i].Attestation = testkit.SignAttestation(key, p)
}

func TestVerifierChecksModelBinding(t *testing.T) {
	f := newAttestedFixture(t)
	res, err := f.verify(t, f.env)
	if err != nil {
		t.Fatal(err)
	}
	mb := res.Verified.ModelBinding
	if mb == nil || mb.Calls != 2 || mb.Provider != testkit.AttestProvider || mb.Host != testkit.AttestHost || mb.Project != testkit.AttestProject ||
		mb.ModelRef != testkit.AttestModelRef || mb.Model != testkit.AttestModel || mb.RegistryDigest != testkit.AttestRegistryDigest ||
		len(mb.AttestationKeyIDs) != 1 || mb.AttestationKeyIDs[0] != dsse.KeyID(f.k.Attestor.Public().(ed25519.PublicKey)) ||
		!canon.ValidDigest(mb.AttestationsDigest) || res.Verified.DriverDigest == "" {
		t.Fatalf("verified %+v binding %+v", res.Verified, mb)
	}
	otherAuth := "sha256:" + strings.Repeat("9", 64)
	cases := []struct {
		name string
		mut  func(*record.Record)
		ok   bool // the record still verifies
	}{
		{"untrusted attestation key", func(r *record.Record) { reattest(t, r, 0, f.k.Other, func(*modelattest.Payload) {}) }, false},
		{"attestation signed by the runner key", func(r *record.Record) { reattest(t, r, 1, f.k.Runner, func(*modelattest.Payload) {}) }, false},
		{"wrong nonce", func(r *record.Record) {
			n := modelattest.Nonce(r.Authorization.Digest, 1)
			reattest(t, r, 0, f.k.Attestor, func(p *modelattest.Payload) { p.Nonce = n })
			r.Model.Binding.Calls[0].Nonce = n
		}, false},
		{"replayed attestation from another authorization", func(r *record.Record) {
			n := modelattest.Nonce(otherAuth, 0)
			reattest(t, r, 0, f.k.Attestor, func(p *modelattest.Payload) { p.Nonce = n })
			r.Model.Binding.Calls[0].Nonce = n
		}, false},
		{"call output_sha256 differs from the attestation", func(r *record.Record) {
			r.Model.Binding.Calls[0].OutputSHA256 = modelattest.OutputSHA256("another output")
		}, false},
		{"attested output_sha256 differs from the call", func(r *record.Record) {
			reattest(t, r, 1, f.k.Attestor, func(p *modelattest.Payload) { p.OutputSHA256 = modelattest.OutputSHA256("another output") })
		}, false},
		{"fewer calls than requests", func(r *record.Record) { r.Model.Binding.Calls = r.Model.Binding.Calls[:1] }, false},
		{"more requests than calls", func(r *record.Record) { r.Model.Requests++ }, false},
		// a runner that drops an attested answer and calls it "unanswered" keeps the counts consistent, but the run passed: refused
		{"a passed run hides an attested call as unanswered", func(r *record.Record) {
			c := r.Model.Binding.Calls[1]
			r.Model.Binding.Calls = r.Model.Binding.Calls[:1]
			r.Model.Unanswered = &record.UnansweredRequests{Requests: 1, InputTokens: c.InputTokens, OutputTokens: c.OutputTokens}
		}, false},
		{"unanswered requests that do not add up", func(r *record.Record) {
			r.Model.Requests++
			r.Model.Unanswered = &record.UnansweredRequests{Requests: 2}
		}, false},
		{"an empty unanswered entry", func(r *record.Record) { r.Model.Unanswered = &record.UnansweredRequests{} }, false},
		{"input token sum", func(r *record.Record) { r.Model.InputTokens++ }, false},
		{"output token sum", func(r *record.Record) { r.Model.OutputTokens-- }, false},
		{"call tokens differ from the attestation", func(r *record.Record) {
			r.Model.Binding.Calls[0].InputTokens++
			r.Model.InputTokens++
		}, false},
		{"mixed provider host", func(r *record.Record) {
			reattest(t, r, 1, f.k.Attestor, func(p *modelattest.Payload) { p.Host = "evil.example" })
		}, false},
		{"mixed provider project", func(r *record.Record) {
			reattest(t, r, 1, f.k.Attestor, func(p *modelattest.Payload) { p.Project = "" })
		}, false},
		{"mixed registry digest", func(r *record.Record) {
			reattest(t, r, 0, f.k.Attestor, func(p *modelattest.Payload) { p.RegistryDigest = strings.Repeat("cd", 32) })
		}, false},
		{"binding names another model_ref", func(r *record.Record) { r.Model.Binding.ModelRef = "scaleway/other" }, false},
		{"binding kind", func(r *record.Record) { r.Model.Binding.Kind = "other" }, false},
		{"seqs out of order", func(r *record.Record) {
			c := r.Model.Binding.Calls
			c[0], c[1] = c[1], c[0]
		}, false},
		{"attestation of another payload type", func(r *record.Record) {
			p := payloadOf(t, r.Model.Binding.Calls[0].Attestation)
			b, _ := canon.Canonical(p)
			r.Model.Binding.Calls[0].Attestation = dsse.Sign(f.k.Attestor, "application/vnd.other+json", b)
		}, false},
		// Stripping the binding is not a forgery the verifier can detect: the record verifies, but without model_binding (skgate refuses it).
		{"binding removed", func(r *record.Record) { r.Model.Binding = nil }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := f.verify(t, f.resign(t, c.mut))
			switch {
			case c.ok && err != nil:
				t.Fatal(err)
			case c.ok && res.Verified.ModelBinding != nil:
				t.Fatal("a record without binding must not yield model_binding")
			case !c.ok && (err == nil || !strings.Contains(err.Error(), "model binding")):
				t.Fatalf("got %v", err)
			}
		})
	}
}

// A binding signed by a key that holds the attestation purpose only in ANOTHER verifier's roots does not verify: the verifier's own roots decide.
func TestVerifierModelBindingNeedsAttestationPurpose(t *testing.T) {
	f := newAttestedFixture(t)
	other := testkit.NewKeys()
	f.k.Attestor = other.Attestor // Roots() now trust another attestation key
	if _, err := f.verify(t, f.env); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("got %v", err)
	}
}
