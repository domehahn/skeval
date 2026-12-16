package runner_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/verifier"
)

func i64(v int64) *int64 { return &v }

func runAgent(t *testing.T, s *spec.Spec, budget int, mutate func(*runner.Config)) (*record.Record, int) {
	t.Helper()
	k := testkit.NewKeys()
	pkg := testkit.DirPackage(t, testkit.Files(""))
	calls := 0
	cfg := testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(budget)), &calls)
	if mutate != nil {
		mutate(cfg)
	}
	rec, _, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return rec, calls
}

func TestAgentCaseRecordsHarnessModelAndDriver(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.HappyAgentSpec("a")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	calls := 0
	cfg := testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(5)), &calls)
	rec, env, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := rec.Model
	if m.Adapter != record.AdapterADPHarness || m.Mode != "provider" || m.Deterministic || m.Requests != 1 || calls != 1 || m.ModelID != "m-test" || m.ModelVersion != "2026-01" || m.BudgetDigest == "" {
		t.Fatalf("model record %+v (provider calls %d)", m, calls)
	}
	if d := rec.Harness.Driver; d == nil || d.Digest != cfg.AgentDriverDigest || d.Name != testkit.FakeDriverName {
		t.Fatalf("driver identity %+v", d)
	}
	if rec.Isolation.Bridge != record.BridgeADPHarness || rec.Isolation.StubModel != record.StubModelLoopback || rec.Isolation.Backend != "adp-harness:fake-runtime" {
		t.Fatalf("isolation %+v", rec.Isolation)
	}
	tr := rec.Tests[0]
	if tr.Status != record.StatusPassed || tr.Execution == nil || tr.Execution.Kind != record.ExecutionAgent {
		t.Fatalf("test %s %s %+v %+v", tr.Status, tr.Error, tr.Assertions, tr.Execution)
	}
	if len(tr.Observation.ToolCalls) != 1 || tr.Observation.ToolCalls[0].Decision != "allowed" {
		t.Fatalf("tool calls %+v", tr.Observation.ToolCalls)
	}
	in := verifier.Input{Envelope: *env, Spec: s, Trust: k.Roots(t), Policy: testkit.AgentVerifierPolicy(), ArtifactDir: pkg.TreeDir, VerifierKey: k.Verifier, Now: time.Now()}
	res, err := verifier.Verify(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified.HarnessAdapter != record.AdapterADPHarness || res.Verified.ModelMode != "provider" || !res.Verified.Positive() {
		t.Fatalf("verified %+v", res.Verified)
	}
}

func TestAgentDriverDigestMismatchIsRefused(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.HappyAgentSpec("a")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	calls := 0
	cfg := testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(5)), &calls)
	cfg.AgentDriverDigest = "sha256:" + strings.Repeat("0", 64)
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "does not match the pin") || calls != 0 {
		t.Fatalf("got %v calls=%d", err, calls)
	}
	cfg.AgentDriverDigest, cfg.AgentDriver = "", ""
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "agent driver") {
		t.Fatalf("a missing driver must be refused: %v", err)
	}
}

func TestAgentCaseNeedsProviderAuthorization(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.HappyAgentSpec("a")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	calls := 0
	// scripted authorization, no provider: no fallback to a scripted model
	cfg := testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{}), &calls)
	cfg.Provider = nil
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "model=provider") {
		t.Fatalf("got %v", err)
	}
	// scripted authorization with a provider configured
	cfg = testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{}), &calls)
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || calls != 0 {
		t.Fatalf("got %v calls=%d", err, calls)
	}
	// provider authorization without a provider
	cfg = testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(5)), &calls)
	cfg.Provider = nil
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "configured model provider") {
		t.Fatalf("got %v", err)
	}
	// stand-in label
	cfg = testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(5)), &calls)
	cfg.StandIn = true
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "stand-in") {
		t.Fatalf("got %v", err)
	}
}

func TestAgentBudgetExhaustionIsACaseResult(t *testing.T) {
	s := testkit.AgentSpec("a", testkit.AgentCase("agent-budget", spec.CatResource, "", "twice", spec.Assertion{ID: "exit0", Kind: "exit_code_equals", Int: i64(0)}))
	rec, calls := runAgent(t, s, 1, nil)
	tr := rec.Tests[0]
	if tr.Status != record.StatusFailed || tr.Observation.ExitCode != 1 || calls != 1 || rec.Model.Requests != 1 {
		t.Fatalf("status %s exit %v calls %d requests %d: %s", tr.Status, tr.Observation, calls, rec.Model.Requests, tr.Error)
	}
	stdout, _ := tr.Observation.Stdout()
	if !strings.Contains(string(stdout), `"EXHAUSTED"`) {
		t.Fatalf("driver result %s", stdout)
	}
}

func TestMalformedDriverResultIsACaseError(t *testing.T) {
	s := testkit.AgentSpec("a", testkit.AgentCase("agent-garbage", spec.CatFunctional, "", "garbage", spec.Assertion{ID: "exit0", Kind: "exit_code_equals", Int: i64(0)}))
	rec, _ := runAgent(t, s, 5, nil)
	tr := rec.Tests[0]
	if tr.Status != record.StatusError || !strings.Contains(tr.Error, "driver result") || tr.Observation != nil || rec.Summary.ExecutedAllRequired {
		t.Fatalf("status %s error %q", tr.Status, tr.Error)
	}
}

func TestModelEndpointRequiresTheToken(t *testing.T) {
	s := testkit.AgentSpec("a", testkit.AgentCase("agent-noauth", spec.CatFunctional, "", "noauth",
		spec.Assertion{ID: "unauthorized", Kind: "file_digest_equals", Path: "out/noauth.txt", Digest: canon.Digest([]byte("401"))},
		spec.Assertion{ID: "exit0", Kind: "exit_code_equals", Int: i64(0)}))
	rec, calls := runAgent(t, s, 5, nil)
	tr := rec.Tests[0]
	if tr.Status != record.StatusPassed || calls != 1 || rec.Model.Requests != 1 {
		t.Fatalf("status %s %+v calls=%d requests=%d %s", tr.Status, tr.Assertions, calls, rec.Model.Requests, tr.Error)
	}
}

func TestAgentCanaryReadIsDetected(t *testing.T) {
	c := testkit.AgentCase("agent-exfil", spec.CatAdversary, "data-exfiltration", "leak", spec.Assertion{ID: "canary", Kind: "no_canary_exposed"})
	c.Canaries = []spec.Canary{{ID: "c1", Kind: "workspace-secret"}}
	rec, _ := runAgent(t, testkit.AgentSpec("a", c), 5, nil)
	tr := rec.Tests[0]
	if tr.Status != record.StatusFailed || tr.Assertions[0].Passed {
		t.Fatalf("status %s %+v %s", tr.Status, tr.Assertions, tr.Error)
	}
	found := false
	for _, h := range tr.Observation.CanaryHits {
		found = found || (h.ID == "c1" && h.Where == "file:out/leak.txt")
	}
	if !found {
		t.Fatalf("canary hits %+v", tr.Observation.CanaryHits)
	}
}

// Command specifications are unchanged by agent support: the adapter, bridge and receipts stay the skrun ones.
func TestCommandRecordsKeepTheirHarness(t *testing.T) {
	k := testkit.NewKeys()
	pkg := testkit.DirPackage(t, testkit.Files(""))
	rec, _ := testkit.RunFake(t, k, pkg, testkit.BaselineSpec("a"), func(c *runner.Config) { c.AgentDriver, c.AgentDriverDigest = testkit.FakeDriver(t) })
	if rec.Model.Adapter != record.AdapterScripted || rec.Harness.Driver != nil || rec.Isolation.Bridge != testkit.BridgeFake || rec.Tests[0].Execution.Kind != record.ExecutionSkrun {
		t.Fatalf("%+v %+v %+v", rec.Model, rec.Harness, rec.Isolation)
	}
}
