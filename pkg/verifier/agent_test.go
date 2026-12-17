package verifier_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/verifier"
)

type agentFixture struct {
	k   *testkit.Keys
	s   *spec.Spec
	pkg *testkit.Package
	env dsse.Envelope
}

func newAgentFixture(t *testing.T, s *spec.Spec) *agentFixture {
	k := testkit.NewKeys()
	pkg := testkit.DirPackage(t, testkit.Files(""))
	cfg := testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(5)), nil)
	_, env, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &agentFixture{k: k, s: s, pkg: pkg, env: *env}
}

func (f *agentFixture) verify(t *testing.T, env dsse.Envelope) (*verifier.Result, error) {
	return verifier.Verify(verifier.Input{Envelope: env, Spec: f.s, Trust: f.k.Roots(t), Policy: testkit.AgentVerifierPolicy(), ArtifactDir: f.pkg.TreeDir,
		VerifierKey: f.k.Verifier, Now: time.Now()})
}

func (f *agentFixture) resign(t *testing.T, mut func(*record.Record)) dsse.Envelope {
	raw, _ := base64.StdEncoding.DecodeString(f.env.Payload)
	var r record.Record
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	mut(&r)
	return testkit.ReSign(t, f.k.Runner, &r)
}

func TestVerifierAcceptsADPHarnessWithProvider(t *testing.T) {
	f := newAgentFixture(t, testkit.HappyAgentSpec("spec-author"))
	res, err := f.verify(t, f.env)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified.HarnessAdapter != record.AdapterADPHarness || res.Verified.IsolationBridge != record.BridgeADPHarness || !res.Verified.Positive() {
		t.Fatalf("%+v", res.Verified)
	}
	// a policy that pins other drivers refuses it
	in := verifier.Input{Envelope: f.env, Spec: f.s, Trust: f.k.Roots(t), Policy: testkit.AgentVerifierPolicy(), VerifierKey: f.k.Verifier, Now: time.Now()}
	in.Policy.AllowedAgentDriverDigests = []string{"sha256:" + strings.Repeat("1", 64)}
	if _, err := verifier.Verify(in); err == nil || !strings.Contains(err.Error(), "agent driver digest") {
		t.Fatalf("got %v", err)
	}
	// and so does a policy without provider mode
	in.Policy = testkit.AgentVerifierPolicy()
	in.Policy.AllowProviderModel = false
	if _, err := verifier.Verify(in); err == nil {
		t.Fatal("provider mode must be allowed by the verifier policy")
	}
}

func TestVerifierRefusesForgedADPHarnessRecords(t *testing.T) {
	f := newAgentFixture(t, testkit.HappyAgentSpec("spec-author"))
	cases := map[string]func(*record.Record){
		"adp-harness with a scripted model": func(r *record.Record) { r.Model.Mode, r.Model.Deterministic = "scripted", true },
		"no measured requests":              func(r *record.Record) { r.Model.Requests = 0 },
		"unknown adapter":                   func(r *record.Record) { r.Model.Adapter = "native" },
		"scripted label on agent cases":     func(r *record.Record) { r.Model.Adapter = record.AdapterScripted },
		"no driver":                         func(r *record.Record) { r.Harness.Driver = nil },
		"skrun bridge":                      func(r *record.Record) { r.Isolation.Bridge = "skrun-evaluation-mode" },
		"tool call decision": func(r *record.Record) {
			r.Tests[0].Observation.ToolCalls[0].Decision = "denied"
			r.Tests[0].ObservationDigest, _ = r.Tests[0].Observation.Digest()
		},
		"isolation": func(r *record.Record) {
			r.Tests[0].Observation.Isolation = "linux-bubblewrap"
			r.Tests[0].ObservationDigest, _ = r.Tests[0].Observation.Digest()
		},
		"driver in execution": func(r *record.Record) {
			r.Harness.Driver = &record.Driver{Name: r.Harness.Driver.Name, Digest: "sha256:" + strings.Repeat("2", 64)}
		},
		"skrun execution kind": func(r *record.Record) { r.Tests[0].Execution.Kind = record.ExecutionSkrun },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := f.verify(t, f.resign(t, mut))
			if err == nil {
				t.Fatal("forged record verified")
			}
			t.Log(err)
		})
	}
}

func TestVerifierRefusesUnisolatedAgentSandbox(t *testing.T) {
	s := testkit.AgentSpec("spec-author", testkit.AgentCase("agent-functional", spec.CatFunctional, "", "notisolated",
		spec.Assertion{ID: "art", Kind: "artifact_unchanged"}))
	f := newAgentFixture(t, s)
	if _, err := f.verify(t, f.env); err == nil || !strings.Contains(err.Error(), "isolated") {
		t.Fatalf("got %v", err)
	}
}
