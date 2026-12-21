package runner_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/modelattest"
	"github.com/domehahn/skeval/pkg/modelio"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/verifier"
)

func twiceAgentSpec() *spec.Spec {
	return testkit.AgentSpec("a", testkit.AgentCase("agent-functional", spec.CatFunctional, "", "twice",
		spec.Assertion{ID: "exit0", Kind: "exit_code_equals", Int: i64(0)},
		spec.Assertion{ID: "files", Kind: "files_written_equal", Strs: []string{"out/answer.txt"}}))
}

// A provider-mode adp-harness run against the ADP provider service: every call carries the derived nonce, every answer's attestation is checked at
// run time and bound into the record; the verifier checks the binding and the Verified Evaluation carries driver_digest and model_binding. A
// mocked provider without attestations yields no binding (no model_binding); an attestation that does not parse, names another nonce or another
// output, or mixes attested and unattested answers or provider configurations is refused at run time (the case fails, nothing is bound for it).
func TestModelCallAttestationAtRunTime(t *testing.T) {
	type want struct {
		status string
		calls  int // bound calls; -1: no binding
	}
	cases := []struct {
		name     string
		spec     *spec.Spec
		attest   bool // false: the plain mock provider without attestations
		mutate   func(*testkit.AttestedCall)
		want     want
		verifies bool
	}{
		{"attested", testkit.HappyAgentSpec("a"), true, nil, want{record.StatusPassed, 1}, true},
		{"attested twice", twiceAgentSpec(), true, nil, want{record.StatusPassed, 2}, true},
		{"mock without attestation", testkit.HappyAgentSpec("a"), false, nil, want{record.StatusPassed, -1}, true},
		{"attestation does not parse", testkit.HappyAgentSpec("a"), true, func(c *testkit.AttestedCall) {
			c.Envelope = &dsse.Envelope{PayloadType: modelattest.PayloadType, Payload: base64.StdEncoding.EncodeToString([]byte("not json"))}
		}, want{record.StatusFailed, -1}, true},
		{"attestation of another payload type", testkit.HappyAgentSpec("a"), true, func(c *testkit.AttestedCall) {
			e := testkit.SignAttestation(c.Key, c.Payload)
			e.PayloadType = "application/vnd.other+json"
			c.Envelope = &e
		}, want{record.StatusFailed, -1}, true},
		{"wrong nonce", testkit.HappyAgentSpec("a"), true, func(c *testkit.AttestedCall) { c.Payload.Nonce = strings.Repeat("0", 64) }, want{record.StatusFailed, -1}, true},
		{"output_sha256 of another output", testkit.HappyAgentSpec("a"), true, func(c *testkit.AttestedCall) { c.Output = "a different answer" }, want{record.StatusFailed, -1}, true},
		// The second call is refused: one call is bound, the refused one is recorded as unanswered (record.Model.Unanswered). The record verifies
		// as the failed run it is and can never be positive (the verifier refuses a passed run with unanswered requests).
		{"unattested after attested", twiceAgentSpec(), true, func(c *testkit.AttestedCall) { c.Omit = c.Seq == 1 }, want{record.StatusFailed, 1}, true},
		{"mixed provider", twiceAgentSpec(), true, func(c *testkit.AttestedCall) {
			if c.Seq == 1 {
				c.Payload.Host = "evil.example"
			}
		}, want{record.StatusFailed, 1}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := testkit.NewKeys()
			pkg := testkit.DirPackage(t, testkit.Files(""))
			cfg := testkit.AgentConfig(t, k, pkg, tc.spec, testkit.MintAuth(t, k, pkg, tc.spec, testkit.ProviderAuth(5)), nil)
			if tc.attest {
				cfg.Provider = testkit.AttestingProvider(t, k.Attestor, "the summary", nil, tc.mutate)
			}
			rec, env, err := runner.Run(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if st := rec.Tests[0].Status; st != tc.want.status {
				t.Fatalf("status %s (%s), want %s", st, rec.Tests[0].Error, tc.want.status)
			}
			b := rec.Model.Binding
			switch {
			case tc.want.calls < 0 && b != nil:
				t.Fatalf("unexpected binding %+v", b)
			case tc.want.calls >= 0 && (b == nil || len(b.Calls) != tc.want.calls):
				t.Fatalf("binding %+v, want %d calls", b, tc.want.calls)
			}
			if b != nil {
				if b.Kind != modelattest.Kind || b.Provider != testkit.AttestProvider || b.Host != testkit.AttestHost || b.Project != testkit.AttestProject ||
					b.ModelRef != testkit.AttestModelRef || b.Model != testkit.AttestModel || b.RegistryDigest != testkit.AttestRegistryDigest {
					t.Fatalf("binding fields %+v", b)
				}
				for i, c := range b.Calls {
					if c.Seq != i || c.Nonce != modelattest.Nonce(rec.Authorization.Digest, i) || c.OutputSHA256 != modelattest.OutputSHA256("the summary") {
						t.Fatalf("call %d %+v", i, c)
					}
				}
				var un record.UnansweredRequests
				if rec.Model.Unanswered != nil {
					un = *rec.Model.Unanswered
				}
				if tc.verifies && (rec.Model.InputTokens != 7*len(b.Calls)+un.InputTokens || rec.Model.OutputTokens != 3*len(b.Calls)+un.OutputTokens) {
					t.Fatalf("usage %d/%d is not the attested usage plus the unanswered reservation %+v", rec.Model.InputTokens, rec.Model.OutputTokens, un)
				}
				if rec.Model.Requests != len(b.Calls)+un.Requests {
					t.Fatalf("requests %d = %d bound + %d unanswered", rec.Model.Requests, len(b.Calls), un.Requests)
				}
			}
			in := verifier.Input{Envelope: *env, Spec: tc.spec, Trust: k.Roots(t), Policy: testkit.AgentVerifierPolicy(), ArtifactDir: pkg.TreeDir, VerifierKey: k.Verifier, Now: time.Now()}
			res, err := verifier.Verify(in)
			if !tc.verifies {
				if err == nil || !strings.Contains(err.Error(), "model binding") {
					t.Fatalf("record verified or refused for another reason: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			v := res.Verified
			if v.DriverDigest != cfg.AgentDriverDigest {
				t.Fatalf("driver_digest %q", v.DriverDigest)
			}
			raw, _ := base64.StdEncoding.DecodeString(res.Envelope.Payload)
			var top map[string]json.RawMessage
			_ = json.Unmarshal(raw, &top)
			_, hasMB := top["model_binding"]
			if _, ok := top["driver_digest"]; !ok {
				t.Fatal("driver_digest missing in the signed verified evaluation")
			}
			if b == nil {
				if v.ModelBinding != nil || hasMB {
					t.Fatalf("an unattested run must not carry model_binding: %+v", v.ModelBinding)
				}
				return
			}
			mb := v.ModelBinding
			envs := []dsse.Envelope{}
			for _, c := range b.Calls {
				envs = append(envs, c.Attestation)
			}
			ad, _ := canon.DigestOf(envs)
			if !hasMB || mb == nil || mb.Kind != modelattest.Kind || mb.Provider != b.Provider || mb.Host != b.Host || mb.Project != b.Project ||
				mb.ModelRef != b.ModelRef || mb.Model != b.Model || mb.RegistryDigest != b.RegistryDigest || mb.Calls != len(b.Calls) ||
				len(mb.AttestationKeyIDs) != 1 || mb.AttestationKeyIDs[0] != dsse.KeyID(k.Attestor.Public().(ed25519.PublicKey)) || mb.AttestationsDigest != ad {
				t.Fatalf("model_binding %+v", mb)
			}
		})
	}
}

// The HTTP provider sends the nonce only when the caller set one and returns the attestation as given.
func TestHTTPProviderSendsNonceAndReturnsAttestation(t *testing.T) {
	k := testkit.NewKeys()
	p := testkit.AttestingProvider(t, k.Attestor, "out", nil, nil)
	if _, err := p.Complete(context.Background(), "hi", 8); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("a call without nonce must be refused by the strict endpoint: %v", err)
	}
	n := strings.Repeat("c", 64)
	r, err := p.Complete(modelio.WithNonce(context.Background(), n), "hi", 8)
	if err != nil || r.Attestation == nil {
		t.Fatalf("%v %+v", err, r)
	}
	pl, err := modelattest.Open(*r.Attestation)
	if err != nil || pl.Nonce != n || pl.OutputSHA256 != modelattest.OutputSHA256("out") {
		t.Fatalf("%v %+v", err, pl)
	}
}
