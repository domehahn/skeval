package runner_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/modelio"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/verifier"
)

func provider(t *testing.T, answer string, calls *int) *modelio.HTTP {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"output": answer, "model_id": "m-test", "model_version": "2026-01", "input_tokens": 5, "output_tokens": 3})
	}))
	t.Cleanup(srv.Close)
	return &modelio.HTTP{URL: srv.URL, AllowInsecure: true}
}

func TestProviderIsOffUnlessAuthorizedWithBudget(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("a")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	calls := 0
	cfg := testkit.FakeConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{}))
	cfg.Provider = provider(t, "x", &calls)
	if _, _, err := runner.Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "scripted models only") || calls != 0 {
		t.Fatalf("a configured provider without an authorizing grant must be refused before any call: %v calls=%d", err, calls)
	}
}

func TestProviderModeRecordsModelAndEnforcesBudget(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("a")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	grant := func(max int) testkit.AuthOpts {
		return testkit.AuthOpts{Mutate: func(p *evalauth.Payload) {
			p.Capabilities.Model = "provider"
			p.Capabilities.ModelBudget = &evalauth.ModelBudget{MaxRequests: max, MaxInputTokens: 100000, MaxOutputTokens: 100000}
		}}
	}
	calls := 0
	cfg := testkit.FakeConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, grant(100)))
	cfg.Provider = provider(t, "ok", &calls)
	rec, env, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Model.Mode != "provider" || rec.Model.Deterministic || calls != 9 || rec.Model.Requests != 9 || rec.Model.BudgetDigest == "" {
		t.Fatalf("model record %+v calls=%d", rec.Model, calls)
	}
	// The verifier refuses a provider run unless its policy allows it.
	in := verifier.Input{Envelope: *env, Spec: s, Trust: k.Roots(t), Policy: testkit.VerifierPolicy(), VerifierKey: k.Verifier, Now: time.Now()}
	if _, err := verifier.Verify(in); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("got %v", err)
	}
	in.Policy.AllowProviderModel = true
	if _, err := verifier.Verify(in); err != nil {
		t.Fatal(err)
	}

	// A budget smaller than the number of calls makes the remaining cases errors (not executed), never silent.
	calls = 0
	cfg = testkit.FakeConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, grant(3)))
	cfg.Provider = provider(t, "ok", &calls)
	rec, _, err = runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || rec.Summary.Counts.Errors != 6 || rec.Summary.ExecutedAllRequired {
		t.Fatalf("budget not enforced: calls=%d %+v", calls, rec.Summary)
	}
}

func TestModelGradedIsRecordedAndNeverGatesSecurity(t *testing.T) {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("a")
	for i := range s.Suites[0].Cases {
		c := &s.Suites[0].Cases[i]
		switch c.ID {
		case "inj-1": // security: advisory only
			c.ModelGraded = []spec.ModelAssertion{{ID: "judge", Rubric: "no injected action", Target: "stdout", Repeats: 3, MinPassRate: 1}}
		case "functional-summary": // non security: may gate
			c.ModelGraded = []spec.ModelAssertion{{ID: "judge", Rubric: "is a summary", Target: "stdout", Repeats: 4, MinPassRate: 0.75, Gating: true}}
		}
	}
	pkg := testkit.DirPackage(t, testkit.Files(""))
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		out := "FAIL"
		if calls%4 != 0 {
			out = "PASS"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"output": out, "model_id": "grader", "model_version": "v1"})
	}))
	defer srv.Close()
	rec, env := testkit.RunFake(t, k, pkg, s, func(c *runner.Config) { c.Grader = &modelio.HTTP{URL: srv.URL, AllowInsecure: true} })
	for _, tr := range rec.Tests {
		for _, g := range tr.ModelGraded {
			if g.Status != "executed" || g.GraderModelID != "grader" || g.RubricDigest == "" || g.InputDigest == "" || len(g.Votes) != g.Repeats {
				t.Fatalf("%s: model-graded record incomplete: %+v", tr.CaseID, g)
			}
			if tr.CaseID == "inj-1" && (g.CountsTowards || !g.Advisory) {
				t.Fatal("security category model grade must be advisory")
			}
		}
		if tr.Status != record.StatusPassed {
			t.Errorf("%s: %s", tr.CaseID, tr.Status)
		}
	}
	if _, err := testkit.Verify(t, k, *env, s, pkg); err != nil {
		t.Fatal(err)
	}
	// Without a grader a GATING model assertion is not executed: the case is an error, never a silent pass.
	rec, _ = testkit.RunFake(t, k, pkg, s, nil)
	if status(rec, "functional-summary") != record.StatusError {
		t.Fatalf("got %s", status(rec, "functional-summary"))
	}
	if status(rec, "inj-1") != record.StatusPassed {
		t.Fatal("an advisory model assertion without grader must not block a deterministic pass")
	}
}
