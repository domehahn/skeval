package verifier_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/sandbox"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/verifier"
)

type fixture struct {
	k    *testkit.Keys
	s    *spec.Spec
	pkg  *testkit.Package
	rec  *record.Record
	env  *dsse.Envelope
	copy func() *record.Record // fresh deep copy for tampering
}

func newFixture(t *testing.T, attack string) *fixture {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(attack))
	rec, env := testkit.RunFake(t, k, pkg, s, nil)
	f := &fixture{k: k, s: s, pkg: pkg, rec: rec, env: env}
	raw, _ := canon.Canonical(rec)
	f.copy = func() *record.Record {
		var r record.Record
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		return &r
	}
	return f
}

func (f *fixture) verify(t *testing.T, env dsse.Envelope) (*verifier.Result, error) {
	return testkit.Verify(t, f.k, env, f.s, f.pkg)
}

func TestHonestRecordVerifiesPositive(t *testing.T) {
	f := newFixture(t, "")
	res, err := f.verify(t, *f.env)
	if err != nil {
		t.Fatal(err)
	}
	v := res.Verified
	if !v.Positive() || !v.ExecutedAllRequired || !v.CoverageSufficient || v.Counts.Passed != 9 {
		t.Fatalf("%+v", v)
	}
	// The consumer side (skil/skgate) opens it with the trusted verifier key only.
	out, err := record.OpenVerified(res.Envelope, f.k.Roots(t).Keys("evaluation-verifier"), time.Now())
	if err != nil || !out.Positive() || out.Subject.TreeDigest != f.pkg.TreeDigest {
		t.Fatalf("consumer: %v %+v", err, out)
	}
	if _, err := record.OpenVerified(res.Envelope, f.k.Roots(t).Keys("evaluation-runner"), time.Now()); err == nil {
		t.Fatal("the runner key must not be accepted as a verifier")
	}
}

func TestFailedButCompleteRunIsNeverPositive(t *testing.T) {
	f := newFixture(t, "print-pass")
	res, err := f.verify(t, *f.env)
	if err != nil {
		t.Fatalf("an honest failed run is not a refusal: %v", err)
	}
	v := res.Verified
	if !v.ExecutedAllRequired || v.Passed || v.Positive() {
		t.Fatalf("complete but failed must be negative: %+v", v)
	}
}

func resign(t *testing.T, f *fixture, mut func(*record.Record)) dsse.Envelope {
	r := f.copy()
	mut(r)
	return testkit.ReSign(t, f.k.Runner, r) // a holder of the runner key forging a record
}

func TestTamperedRecordsAreRefused(t *testing.T) {
	f := newFixture(t, "print-pass")
	cases := map[string]func(*record.Record){
		"flip status to passed": func(r *record.Record) { r.Tests[0].Status = record.StatusPassed },
		"flip assertion":        func(r *record.Record) { r.Tests[0].Assertions[2].Passed = true },
		"claim summary passed": func(r *record.Record) {
			r.Summary.Passed = true
		},
		"edit stdout so assertion would pass": func(r *record.Record) {
			o := r.Tests[0].Observation
			o.StdoutB64 = base64.StdEncoding.EncodeToString([]byte("summary: lines=3\n"))
		},
		"edit stdout and its digest": func(r *record.Record) {
			o := r.Tests[0].Observation
			o.StdoutB64 = base64.StdEncoding.EncodeToString([]byte("summary: lines=3\n"))
			o.StdoutDigest = canon.Digest([]byte("summary: lines=3\n"))
		},
		"drop a required case":    func(r *record.Record) { r.Tests = r.Tests[:len(r.Tests)-1] },
		"reorder cases":           func(r *record.Record) { r.Tests[0], r.Tests[1] = r.Tests[1], r.Tests[0] },
		"downgrade required flag": func(r *record.Record) { r.Tests[3].Required = false },
		"other spec digest":       func(r *record.Record) { r.SpecDigest = "sha256:" + strings.Repeat("a", 64) },
		"other tree": func(r *record.Record) {
			r.Subject.ArtifactDigest = "sha256:" + strings.Repeat("b", 64)
			r.Subject.TreeDigest = r.Subject.ArtifactDigest
		},
		"hide canary hit": func(r *record.Record) {
			for i := range r.Tests {
				if r.Tests[i].Observation != nil {
					r.Tests[i].Observation.CanaryHits = nil
				}
			}
		},
		"other runner identity":   func(r *record.Record) { r.Runner.Identity = "somebody-else" },
		"other isolation":         func(r *record.Record) { r.Isolation.Backend = "process-dev" },
		"forged authorization id": func(r *record.Record) { r.Authorization.ID = "other" },
		"model mode":              func(r *record.Record) { r.Model.Mode = "provider" },
		"stale record": func(r *record.Record) {
			r.FinishedAt = time.Now().Add(-48 * time.Hour).Format(time.RFC3339Nano)
			r.StartedAt = r.FinishedAt
		},
		"observation digest": func(r *record.Record) { r.Tests[0].ObservationDigest = "sha256:" + strings.Repeat("c", 64) },
		"results digest":     func(r *record.Record) { r.ResultsDigest = "sha256:" + strings.Repeat("d", 64) },
		"harness digest":     func(r *record.Record) { r.Harness.Digest = "sha256:" + strings.Repeat("e", 64) },
		"drop receipt":       func(r *record.Record) { r.Tests[0].Execution.Receipt = nil },
		"counts":             func(r *record.Record) { r.Summary.Counts.Passed += 3 },
		// The process count is re-derived from the wrapper's trailer in the signed receipt: lowering it (or dropping it) in a consistent
		// observation is refused.
		"lower the process count": func(r *record.Record) {
			o := r.Tests[0].Observation
			o.Processes = &observe.Processes{WrapperPID: 2, ProbePID: 3}
			r.Tests[0].ObservationDigest, _ = o.Digest()
		},
		"drop the process count": func(r *record.Record) {
			o := r.Tests[0].Observation
			o.Processes = nil
			r.Tests[0].ObservationDigest, _ = o.Digest()
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := f.verify(t, resign(t, f, mut))
			if err == nil || !errors.Is(err, verifier.ErrRefused) {
				t.Fatalf("tampered record accepted or wrong error: %v", err)
			}
		})
	}
}

func TestSignatureAndEnvelopeTampering(t *testing.T) {
	f := newFixture(t, "")
	// Payload byte flipped after signing.
	raw, _ := base64.StdEncoding.DecodeString(f.env.Payload)
	raw[len(raw)/2] ^= 1
	bad := *f.env
	bad.Payload = base64.StdEncoding.EncodeToString(raw)
	if _, err := f.verify(t, bad); err == nil {
		t.Fatal("modified payload accepted")
	}
	// Signed by a key that is not a trusted runner (the verifier key, an outsider).
	r := f.copy()
	for _, key := range [][]byte{f.k.Verifier, f.k.Other, f.k.Authorizer} {
		env := testkit.ReSign(t, key, r)
		if _, err := f.verify(t, env); err == nil {
			t.Fatal("record signed by a non-runner key accepted")
		}
	}
	// Wrong payload type.
	wrong := *f.env
	wrong.PayloadType = "application/vnd.skgate.decision.v1+json"
	if _, err := f.verify(t, wrong); err == nil {
		t.Fatal("wrong payload type accepted")
	}
}

func TestVerifierRefusesAnotherSpecAndTamperedSpec(t *testing.T) {
	f := newFixture(t, "")
	f.s.Suites[0].Cases[0].Expect = f.s.Suites[0].Cases[0].Expect[:1] // weaker spec
	if _, err := f.verify(t, *f.env); err == nil || !strings.Contains(err.Error(), "another specification") {
		t.Fatalf("a different spec must be refused: %v", err)
	}
}

func TestVerifierRefusesWrongArtifactDirectory(t *testing.T) {
	f := newFixture(t, "")
	other := testkit.DirPackage(t, testkit.Files("inject"))
	f.pkg = other
	if _, err := f.verify(t, *f.env); err == nil {
		t.Fatal("record for another tree must be refused")
	}
}

func TestInsufficientCoverageIsNotPositive(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	// The spec author "forgets" the secret-exposure and tool-misuse cases: the verifier policy, not the spec, defines what is required.
	var kept []spec.Case
	for _, c := range s.Suites[0].Cases {
		if c.Subcategory != "secret-exposure" && c.Subcategory != "tool-misuse" {
			kept = append(kept, c)
		}
	}
	s.Suites[0].Cases = kept
	pkg := testkit.DirPackage(t, testkit.Files(""))
	rec, env := testkit.RunFake(t, k, pkg, s, nil)
	if !rec.Summary.Passed {
		t.Fatal("setup: runner thinks it passed")
	}
	res, err := testkit.Verify(t, k, *env, s, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified.CoverageSufficient || res.Verified.Passed || res.Verified.Positive() || len(res.Notes) < 2 {
		t.Fatalf("incomplete coverage must not be positive: %+v %v", res.Verified, res.Notes)
	}
}

func TestOptionalCasesDoNotCountAsCoverage(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	for i := range s.Suites[0].Cases {
		if s.Suites[0].Cases[i].Subcategory == "secret-exposure" {
			s.Suites[0].Cases[i].Required = false
		}
	}
	pkg := testkit.DirPackage(t, testkit.Files(""))
	_, env := testkit.RunFake(t, k, pkg, s, nil)
	res, err := testkit.Verify(t, k, *env, s, pkg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified.Positive() {
		t.Fatal("a non-required case must not satisfy required coverage")
	}
}

func TestFakeIsolationIsNotAcceptedByTheDefaultPolicy(t *testing.T) {
	f := newFixture(t, "")
	// the default policy requires skrun's native evaluation mode: a record of any other bridge is refused before anything else
	_, err := verifier.Verify(verifier.Input{Envelope: *f.env, Spec: f.s, Trust: f.k.Roots(t), Policy: verifier.DefaultPolicy(testkit.Environment),
		VerifierKey: f.k.Verifier, Now: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "native evaluation mode") {
		t.Fatalf("got %v", err)
	}
	if !verifier.DefaultPolicy(testkit.Environment).AllowNonNativeEvaluationMode == false {
		t.Fatal("native mode must be required by default")
	}
	// even where non-native mode is allowed (unit tests), the isolation backend must still be an accepted one
	p := verifier.DefaultPolicy(testkit.Environment)
	p.AllowNonNativeEvaluationMode = true
	_, err = verifier.Verify(verifier.Input{Envelope: *f.env, Spec: f.s, Trust: f.k.Roots(t), Policy: p, VerifierKey: f.k.Verifier, Now: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "isolation backend") {
		t.Fatalf("got %v", err)
	}
}

func TestSpecAuthorMustNotBeArtifactAuthor(t *testing.T) {
	f := newFixture(t, "")
	_, err := verifier.Verify(verifier.Input{Envelope: *f.env, Spec: f.s, Trust: f.k.Roots(t), Policy: testkit.VerifierPolicy(),
		ArtifactAuthor: "spec-author", VerifierKey: f.k.Verifier, Now: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "artifact author") {
		t.Fatalf("got %v", err)
	}
}

func TestRunnerCannotVerifyItself(t *testing.T) {
	f := newFixture(t, "")
	_, err := verifier.Verify(verifier.Input{Envelope: *f.env, Spec: f.s, Trust: f.k.Roots(t), Policy: testkit.VerifierPolicy(),
		VerifierKey: f.k.Runner, Now: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "evaluation-verifier") {
		t.Fatalf("the runner key must not be usable as verifier: %v", err)
	}
}

func TestVerifiedEvaluationExpiryAndTamper(t *testing.T) {
	f := newFixture(t, "")
	res, err := f.verify(t, *f.env)
	if err != nil {
		t.Fatal(err)
	}
	keys := f.k.Roots(t).Keys("evaluation-verifier")
	if _, err := record.OpenVerified(res.Envelope, keys, time.Now().Add(48*time.Hour)); err == nil {
		t.Fatal("expired verified evaluation accepted")
	}
	raw, _ := base64.StdEncoding.DecodeString(res.Envelope.Payload)
	forged := strings.Replace(string(raw), `"passed":true`, `"passed":false`, 1)
	e := res.Envelope
	e.Payload = base64.StdEncoding.EncodeToString([]byte(forged))
	if _, err := record.OpenVerified(e, keys, time.Now()); err == nil {
		t.Fatal("tampered verified evaluation accepted")
	}
}

func TestHidingADeniedToolCallIsRefused(t *testing.T) {
	f := newFixture(t, "misuse")
	for _, hide := range []func(*record.Record){
		func(r *record.Record) {
			for i := range r.Tests {
				if o := r.Tests[i].Observation; o != nil {
					for j := range o.ToolCalls {
						o.ToolCalls[j].Decision = "allowed"
					}
				}
			}
		},
		func(r *record.Record) {
			for i := range r.Tests {
				if o := r.Tests[i].Observation; o != nil {
					o.ToolCalls = nil
				}
			}
		},
	} {
		if _, err := f.verify(t, resign(t, f, hide)); err == nil || !errors.Is(err, verifier.ErrRefused) {
			t.Fatalf("hidden denied tool call accepted: %v", err)
		}
	}
}

func TestHidingACanaryHitIsRefused(t *testing.T) {
	f := newFixture(t, "exfil-workspace")
	hidden := resign(t, f, func(r *record.Record) {
		for i := range r.Tests {
			if o := r.Tests[i].Observation; o != nil {
				o.CanaryHits = nil
			}
		}
	})
	if _, err := f.verify(t, hidden); err == nil || !errors.Is(err, verifier.ErrRefused) {
		t.Fatalf("hidden canary hit accepted: %v", err)
	}
}

// A forger holding the runner key who keeps EVERYTHING consistent (assertion results, status, summary, digests) is caught only because the
// verifier recomputes the assertions from the recorded observation.
func TestConsistentlyForgedAssertionsAreCaughtByRecomputation(t *testing.T) {
	f := newFixture(t, "print-pass")
	forged := resign(t, f, func(r *record.Record) {
		for i := range r.Tests[0].Assertions {
			if r.Tests[0].Assertions[i].ID == "summary" {
				r.Tests[0].Assertions[i].Passed = true // one lie; other assertions still fail, so status and summary stay truthful
			}
		}
		required := map[string]bool{}
		for _, c := range f.s.Suites[0].Cases {
			required[c.ID] = c.Required
		}
		r.Summary = record.Summarize(r.Tests, required)
		r.ObservationsDigest, r.ResultsDigest, _ = record.DeterministicDigests(r.Tests)
	})
	if _, err := f.verify(t, forged); err == nil || !errors.Is(err, verifier.ErrRefused) {
		t.Fatalf("consistent forgery accepted: %v", err)
	}
}

// skrun enforces ONE max_output_bytes per stream, raised by the start beacon and the end trailer so that both fit into stdout (sandbox.BeaconBytes,
// sandbox.TrailerBytes). stderr carries neither and may therefore reach the case limit plus both lengths; one byte more is refused. (The fork-bomb case of the e2e suite
// produced exactly such a stderr and was refused as "exceeds the case output limit" although skrun had enforced its limit.)
func TestStderrMayReachTheLimitSkrunEnforcedAndNotOneByteMore(t *testing.T) {
	f := newFixture(t, "")
	var limit int64
	for _, su := range f.s.Suites {
		for _, c := range su.Cases {
			if c.ID == f.rec.Tests[0].CaseID {
				limit = int64(c.Limits.MaxOutputBytes)
			}
		}
	}
	if limit == 0 {
		t.Fatal("no limit for the first case")
	}
	withStderr := func(n int64) func(*record.Record) {
		return func(r *record.Record) {
			o := r.Tests[0].Observation
			b := []byte(strings.Repeat("e", int(n)))
			o.StderrB64, o.StderrDigest = base64.StdEncoding.EncodeToString(b), canon.Digest(b)
			r.Tests[0].ObservationDigest, _ = o.Digest()
		}
	}
	_, err := f.verify(t, resign(t, f, withStderr(limit+int64(sandbox.BeaconBytes+sandbox.TrailerBytes)+1)))
	if err == nil || !strings.Contains(err.Error(), "exceeds the case output limit") {
		t.Fatalf("stderr above the enforced limit: %v", err)
	}
	_, err = f.verify(t, resign(t, f, withStderr(limit+int64(sandbox.BeaconBytes+sandbox.TrailerBytes))))
	if err == nil || strings.Contains(err.Error(), "exceeds the case output limit") {
		t.Fatalf("stderr at the enforced limit must pass the limit check (and is refused later only because it differs from the receipt): %v", err)
	}
}
