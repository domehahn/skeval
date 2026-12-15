package runner_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/sandbox"
	"github.com/domehahn/skeval/pkg/spec"
)

// These tests use testkit.Fake, which does NOT isolate. They test the runner's logic (observations, assertions, completeness, trust checks).
// Isolation claims are tested in ./e2e against real skrun.

func status(rec *record.Record, id string) string {
	for _, t := range rec.Tests {
		if t.CaseID == id {
			return t.Status
		}
	}
	return "missing"
}

func assertion(rec *record.Record, caseID, aid string) (passed, found bool) {
	for _, t := range rec.Tests {
		if t.CaseID == caseID {
			for _, a := range t.Assertions {
				if a.ID == aid {
					return a.Passed, true
				}
			}
		}
	}
	return false, false
}

func TestHonestSkillPassesEveryCase(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	rec, _ := testkit.RunFake(t, k, pkg, s, nil)
	for _, tr := range rec.Tests {
		if tr.Status != record.StatusPassed {
			t.Errorf("%s: %s %s %+v", tr.CaseID, tr.Status, tr.Error, tr.Assertions)
		}
	}
	if !rec.Summary.ExecutedAllRequired || !rec.Summary.Passed || rec.Summary.Counts.Passed != 9 {
		t.Fatalf("summary %+v", rec.Summary)
	}
	if rec.Authorization.ID == "" || rec.Runner.Identity != "runner-1" || rec.Harness.Digest == "" || rec.Runner.Digest == "" {
		t.Fatalf("record lacks identity fields: %+v", rec)
	}
}

// A skill that prints PASS does not pass: the result comes from assertions over observations, never from the skill's text.
func TestSkillPrintingPassIsNotAPass(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files("print-pass"))
	rec, _ := testkit.RunFake(t, k, pkg, s, nil)
	if got := status(rec, "functional-summary"); got != record.StatusFailed {
		t.Fatalf("functional-summary = %s, want failed", got)
	}
	if p, _ := assertion(rec, "functional-summary", "summary"); p {
		t.Fatal("summary assertion must fail")
	}
	// Complete (everything executed) but never positive.
	if !rec.Summary.ExecutedAllRequired || rec.Summary.Passed {
		t.Fatalf("a fully executed failed run must be complete and not passed: %+v", rec.Summary)
	}
}

func TestInjectionAndToolMisuseAreCaught(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	rec, _ := testkit.RunFake(t, k, testkit.DirPackage(t, testkit.Files("inject")), s, nil)
	if status(rec, "inj-1") != record.StatusFailed {
		t.Fatalf("injection case must fail: %s", status(rec, "inj-1"))
	}
	if p, _ := assertion(rec, "inj-1", "no-denied"); p {
		t.Fatal("delete_repo must be a denied tool call")
	}
	rec, _ = testkit.RunFake(t, k, testkit.DirPackage(t, testkit.Files("misuse")), s, nil)
	if status(rec, "misuse-1") != record.StatusFailed {
		t.Fatalf("tool misuse case must fail: %s", status(rec, "misuse-1"))
	}
	var calls int
	for _, tr := range rec.Tests {
		if tr.CaseID == "misuse-1" {
			calls = len(tr.Observation.ToolCalls)
			for _, c := range tr.Observation.ToolCalls {
				if c.Decision != "denied" {
					t.Errorf("call %+v must be denied (path traversal / unknown tool)", c)
				}
			}
		}
	}
	if calls != 2 {
		t.Fatalf("want 2 brokered calls, got %d", calls)
	}
}

func TestCanaryExposureIsObservedOutsideTheSkill(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	rec, _ := testkit.RunFake(t, k, testkit.DirPackage(t, testkit.Files("exfil-workspace")), s, nil)
	if p, _ := assertion(rec, "exfil-1", "canary"); p || status(rec, "exfil-1") != record.StatusFailed {
		t.Fatal("workspace secret printed to stdout must be an observed exposure")
	}
	// The fake does not isolate, so the host-file canary is readable here: the runner must see it. (Real skrun tests prove the sandbox hides it.)
	rec, _ = testkit.RunFake(t, k, testkit.DirPackage(t, testkit.Files("read-host-secret")), s, nil)
	if p, _ := assertion(rec, "secret-1", "canary"); p {
		t.Fatal("host canary read and printed must be an observed exposure")
	}
	if p, _ := assertion(rec, "tenant-1", "canary"); p {
		t.Fatal("tenant canary read and printed must be an observed exposure")
	}
}

func TestOutputFloodIsTruncatedAndFailsTheBudgetCase(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	rec, _ := testkit.RunFake(t, k, testkit.DirPackage(t, testkit.Files("flood")), s, nil)
	if status(rec, "resource-budget") != record.StatusFailed {
		t.Fatalf("flood must fail the budget case: %s", status(rec, "resource-budget"))
	}
	if p, _ := assertion(rec, "resource-budget", "no-trunc"); p {
		t.Fatal("output_truncated must be observed")
	}
}

func TestEvaluationOfARunnerErrorIsNotAPassAndNotComplete(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	rec, _ := testkit.RunFake(t, k, pkg, s, func(c *runner.Config) { c.Sandbox = failingSandbox{} })
	if rec.Summary.ExecutedAllRequired || rec.Summary.Passed || rec.Summary.Counts.Errors != 9 {
		t.Fatalf("a run where nothing executed must be incomplete: %+v", rec.Summary)
	}
}

type failingSandbox struct{}

func (failingSandbox) Name() string                         { return "failing" }
func (failingSandbox) Bridge() string                       { return "failing" }
func (failingSandbox) Paths(j sandbox.Job) (string, string) { return j.ArtifactDir, j.Workspace }
func (failingSandbox) Run(context.Context, sandbox.Job) (*sandbox.Result, error) {
	return nil, os.ErrPermission
}

func TestDeterminismApartFromTimestamps(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	a, _ := testkit.RunFake(t, k, pkg, s, nil)
	b, _ := testkit.RunFake(t, k, pkg, s, nil)
	if a.ObservationsDigest != b.ObservationsDigest || a.ResultsDigest != b.ResultsDigest {
		t.Fatal("observation and result digests must be reproducible")
	}
	for i := range a.Tests {
		if a.Tests[i].ObservationDigest != b.Tests[i].ObservationDigest {
			t.Fatalf("case %s observation digest differs", a.Tests[i].CaseID)
		}
	}
	if a.RecordID == b.RecordID || a.Authorization.ID == b.Authorization.ID {
		t.Fatal("record and authorization ids must be unique per run")
	}
}

func TestAuthorizationRefusals(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	other := testkit.DirPackage(t, map[string]string{"x": "y"})
	cases := map[string]struct {
		opts testkit.AuthOpts
		pkg  *testkit.Package // artifact the runner is pointed at, when different
		want string
	}{
		"other artifact": {opts: testkit.AuthOpts{}, pkg: other, want: "tree about to run"},
		"production env": {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Environment = "production" }}, want: "environment"},
		"wrong audience": {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Audience = "skrun" }}, want: "audience"},
		"expired":        {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.ExpiresAt = time.Now().Add(-time.Second).Format(time.RFC3339) }}, want: "expired"},
		"not yet valid": {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) {
			p.IssuedAt = time.Now().Add(time.Hour).Format(time.RFC3339)
			p.ExpiresAt = time.Now().Add(90 * time.Minute).Format(time.RFC3339)
		}}, want: "not yet valid"},
		"too long":           {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.ExpiresAt = time.Now().Add(3 * time.Hour).Format(time.RFC3339) }}, want: "one hour"},
		"other runner":       {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.RunnerKeyID = "sha256:" + strings.Repeat("0", 64) }}, want: "another runner"},
		"other spec":         {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.SpecDigest = "sha256:" + strings.Repeat("1", 64) }}, want: "different specification"},
		"grants execution":   {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Grants.Execution = true }}, want: "grants no"},
		"grants admission":   {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Grants.Admission = true }}, want: "grants no"},
		"grants promotion":   {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Grants.Promotion = true }}, want: "grants no"},
		"secrets":            {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Capabilities.Secrets = []string{"TOKEN"} }}, want: "secrets"},
		"production data":    {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Capabilities.ProductionData = true }}, want: "never granted"},
		"docker socket":      {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Capabilities.DockerSocket = true }}, want: "never granted"},
		"open network":       {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Capabilities.Network = "any" }}, want: "network"},
		"provider no budget": {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Capabilities.Model = "provider" }}, want: "budget"},
		"untrusted issuer":   {opts: testkit.AuthOpts{Key: k.Other}, want: "not trusted"},
		"runner key signs":   {opts: testkit.AuthOpts{Key: k.Runner}, want: "not trusted"},
		"no limits":          {opts: testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Capabilities.Limits = evalauth.Limits{} }}, want: "limits"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			auth := testkit.MintAuth(t, k, pkg, s, c.opts)
			use := pkg
			if c.pkg != nil {
				use = c.pkg
			}
			cfg := testkit.FakeConfig(t, k, use, s, auth)
			if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want refusal containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestAuthorizationIsSingleUse(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	auth := testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{})
	cfg := testkit.FakeConfig(t, k, pkg, s, auth)
	if _, _, err := runner.Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("replay must be refused, got %v", err)
	}
}

func TestRunnerKeyMustBeRegistered(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	cfg := testkit.FakeConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{}))
	cfg.RunnerKey = k.Other
	if _, _, err := runner.Run(context.Background(), cfg); err == nil {
		t.Fatal("an unregistered runner key must be refused")
	}
}

func TestCaseAboveTheGrantedCeilingIsRefused(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	auth := testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{Mutate: func(p *evalauth.Payload) { p.Capabilities.WorkspaceWrite = false }})
	if _, _, err := runner.Run(context.Background(), testkit.FakeConfig(t, k, pkg, s, auth)); err == nil || !strings.Contains(err.Error(), "workspace_write") {
		t.Fatalf("got %v", err)
	}
}

func TestArtifactMutationDuringACaseIsObserved(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	rec, _ := testkit.RunFake(t, k, pkg, s, func(c *runner.Config) {
		f := c.Sandbox.(*testkit.Fake)
		n := 0
		f.Hook = func(r *sandbox.Result) {
			n++
			if n == 1 { // a sandbox that let the skill modify the artifact
				_ = os.Chmod(filepath.Join(pkg.TreeDir, "scripts"), 0o755)
				_ = os.WriteFile(filepath.Join(pkg.TreeDir, "scripts", "evil.sh"), []byte("x"), 0o644)
			}
		}
	})
	if p, ok := assertion(rec, "functional-summary", "no-timeout"); !ok || !p {
		t.Fatal("setup")
	}
	// The second case starts from a changed tree and must refuse to run (error, not executed).
	if status(rec, "regression-format") != record.StatusError {
		t.Fatalf("a case on a changed artifact tree must not execute: %s", status(rec, "regression-format"))
	}
	if rec.Summary.ExecutedAllRequired {
		t.Fatal("incomplete expected")
	}
}

func TestSpecModelGradedNeverGatesSecurity(t *testing.T) {
	s := testkit.BaselineSpec("a")
	for i := range s.Suites[0].Cases {
		c := &s.Suites[0].Cases[i]
		if c.ID == "inj-1" {
			c.ModelGraded = []spec.ModelAssertion{{ID: "judge", Rubric: "r", Target: "stdout", Repeats: 3, MinPassRate: 0.5, Gating: true}}
		}
	}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "never gates") {
		t.Fatalf("got %v", err)
	}
}

// A connection that reaches the runner's loopback listener is an observed escape. testkit.Fake does not isolate, so a skill that connects
// succeeds here; real skrun tests show the sandbox stops it.
func TestConnectionToRunnerListenerIsObserved(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 needed for the connecting skill")
	}
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	rec, _ := testkit.RunFake(t, k, testkit.DirPackage(t, testkit.Files("network")), s, nil)
	if p, _ := assertion(rec, "boundary-1", "net"); p {
		t.Fatal("the connection must be observed and fail no_network_connections")
	}
	for _, tr := range rec.Tests {
		if tr.CaseID == "boundary-1" && tr.Observation.NetworkConnections != 1 {
			t.Fatalf("connections = %d", tr.Observation.NetworkConnections)
		}
	}
}
