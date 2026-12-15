// Package e2e runs the real runner (skrun sandbox) against real skil-built packages.
//
// Needs SKEVAL_SKIL_BIN (skil built from feat/evidence-pipeline) and SKEVAL_SKRUN_BIN (skrun main). Without them every test skips with a
// message; CI for this repository therefore does not claim them. Attack tests that need Linux namespaces or python3 run in the docker image
// described in docs/EVALUATION_RECORD.md.
package e2e

import (
	"runtime"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/verifier"
)

func status(rec *record.Record, id string) string {
	for _, t := range rec.Tests {
		if t.CaseID == id {
			return t.Status
		}
	}
	return "missing"
}

func assertionPassed(rec *record.Record, caseID, aid string) (bool, bool) {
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

func TestHonestSkillPassesAndVerifies(t *testing.T) {
	tl := testkit.RequireTools(t)
	k := testkit.NewKeys()
	pkg := testkit.BuildPackage(t, tl, "honest", testkit.Files(""))
	s := testkit.BaselineSpec("spec-author")
	auth := testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{})
	rec, env, err := testkit.Run(t, tl, k, pkg, s, auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("backend=%s platform=%s", rec.Isolation.Backend, rec.Isolation.Platform)
	for _, tr := range rec.Tests {
		if tr.Status != record.StatusPassed {
			t.Errorf("case %s status %s err=%s assertions=%+v", tr.CaseID, tr.Status, tr.Error, tr.Assertions)
		}
	}
	if !rec.Summary.ExecutedAllRequired || !rec.Summary.Passed {
		t.Fatalf("summary %+v", rec.Summary)
	}
	res, err := verifier.Verify(verifier.Input{Envelope: *env, Spec: s, Trust: k.Roots(t), Policy: verifier.DefaultPolicy(testkit.Environment),
		ArtifactDir: pkg.TreeDir, VerifierKey: k.Verifier, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified.Positive() {
		t.Fatalf("verified evaluation not positive: %+v notes=%v", res.Verified, res.Notes)
	}
	_ = runtime.GOOS
}
