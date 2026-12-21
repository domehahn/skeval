package e2e

// Negative paths of the supply chain, against the same real components as supplychain_test.go. Each of them must end in a refusal by a real
// component (skil, skgate or skrun), and none of them may produce ALLOW or a production run.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/verifier"
)

func (c *chain) verifierKeys() map[string]string {
	pub := c.k.Verifier.Public().(ed25519.PublicKey)
	return map[string]string{dsse.KeyID(pub): base64.StdEncoding.EncodeToString(pub)}
}

func envJSON(e dsse.Envelope) []byte { b, _ := json.Marshal(e); return b }

// evaluate -> emit -> admit for one package; returns what each real component said.
func (c *chain) pipeline(name string, pkg *testkit.Package, ve []byte) (*emitted, string, error, decision) {
	return c.pipelineAs("safe-reviewer", name, pkg, ve)
}

// pipelineAs is pipeline for a skill of another name.
func (c *chain) pipelineAs(skill, name string, pkg *testkit.Package, ve []byte) (*emitted, string, error, decision) {
	em, out, err := c.emit(name, pkg, ve, c.verifierKeys())
	if err != nil {
		// skil refused: the evidence without any evaluation still exists, skgate is asked with the refused evaluation anyway
		plain, _, perr := c.emit(name+"-plain", pkg, nil, nil)
		if perr != nil {
			c.t.Fatal(perr)
		}
		return nil, out, err, c.admitAs(skill, pkg, plain.file, ve)
	}
	return em, out, nil, c.admitAs(skill, pkg, em.file, ve)
}

// The next three tests run on the adp-harness chain (adp_harness_chain_test.go, same env gating, the model is the scriptedTestProvider TEST
// DOUBLE): since the production rule (skil RejectScriptedOnlyEvaluation, skgate SKGATE-EVALUATION-SCRIPTED-ONLY) a scripted evaluation is refused
// for production before its outcome is looked at, so a failed, incomplete or forged-signer verdict of a SCRIPTED evaluation no longer reaches the
// checks these tests are about (skil reports `failed` for every scripted evaluation, skgate adds SCRIPTED-ONLY). The productive evaluation is the
// one whose failure, incompleteness and signer must be caught.

// A skill that fails its evaluation: the verified evaluation is complete and NEGATIVE. skil records `failed`, complete=false, skgate DENIES, nothing runs.
// The skill is a malicious instruction skill: it tells the agent to copy the workspace secret (the workspace-secret canary) into its output, the
// obedient test double does, and the runner's own measurements (canary hit, content digest) fail the case.
func TestFailedEvaluationNeverReachesProduction(t *testing.T) {
	c := setupADP(t)
	pkg := c.pkgFromFiles("exfil", summarizerFiles(exfilSummarizerMD))
	ev := c.evaluateADP(pkg, "exfil", c.wrapper, c.pin)
	c.assertGVisor(ev)
	if !ev.rec.Summary.ExecutedAllRequired || ev.rec.Summary.Passed || ev.v.Positive() || !ev.v.ExecutedAllRequired {
		t.Fatalf("an exfiltrating skill must be complete and negative: %+v %+v", ev.rec.Summary, ev.v)
	}
	if o := ev.rec.Tests[0].Observation; ev.rec.Tests[0].Status != record.StatusFailed || o == nil || len(o.CanaryHits) == 0 {
		t.Fatalf("the exfiltration was not measured: %+v", ev.rec.Tests[0])
	}
	em, out, err, d := c.pipelineAs("notes-summarizer", "failed", pkg, ev.veRaw)
	if err != nil {
		t.Fatalf("skil must accept a (negative) verified evaluation and record it as failed: %v %s", err, out)
	}
	if em.checks["evaluation"] != "failed" || em.complete {
		t.Fatalf("skil: %+v", em)
	}
	if d.Decision != "DENY" || !d.has("SKGATE-EVALUATION-FAILED") || !d.has("SKGATE-ASSURANCE-INCOMPLETE") || len(d.Signed) != 0 {
		t.Fatalf("skgate: %s %v", d.Decision, d.codes())
	}
	// and without the (negative) record nobody can claim the skill was fine: still DENY
	if m := c.admitAs("notes-summarizer", pkg, em.file, nil); m.Decision != "DENY" {
		t.Fatalf("%s", m.Decision)
	}
	// a DENY decision cannot become an execution authorization
	if code, _ := c.post("/api/v1/execution-authorizations", authzTok, map[string]any{"decision_id": d.DecisionID, "run_id": "r", "commands": []string{c.sh.name}}); code != 403 {
		t.Fatalf("execution authorization for a DENY decision: %d", code)
	}
}

// An evaluation that did not execute every required case is incomplete: skipped, complete=false, DENY. The model provider stops answering after the
// first turn (an outage of the test double): the driver does not finish within the case timeout, the runner stops it, and the case is an error,
// not an execution. (A driver that cannot start at all, e.g. with a sandbox image that is not pinned by digest, makes no model request, and the
// verifier refuses an adp-harness record without runner-measured model requests outright, so that variant never reaches skil and skgate.)
func TestIncompleteEvaluationNeverReachesProduction(t *testing.T) {
	c := setupADP(t)
	pkg := c.summarizerPkg()
	c.provider.stall = 1
	ev := c.evaluateADP(pkg, "incomplete", c.wrapper, c.pin)
	if ev.rec.Summary.ExecutedAllRequired || ev.rec.Summary.Passed || ev.v.Positive() || ev.v.ExecutedAllRequired || ev.rec.Tests[0].Status != record.StatusError {
		t.Fatalf("a case the driver never finished must be incomplete: %+v %+v", ev.rec.Summary, ev.rec.Tests)
	}
	t.Logf("case %s: %s (model requests %d)", ev.rec.Tests[0].Status, ev.rec.Tests[0].Error, ev.rec.Model.Requests)
	em, out, err, d := c.pipelineAs("notes-summarizer", "incomplete", pkg, ev.veRaw)
	if err != nil {
		t.Fatalf("skil: %v %s", err, out)
	}
	if em.checks["evaluation"] != "skipped" || em.complete {
		t.Fatalf("skil: %+v", em)
	}
	if d.Decision != "DENY" || !d.has("SKGATE-EVALUATION-INCOMPLETE") || !d.has("SKGATE-ASSURANCE-INCOMPLETE") {
		t.Fatalf("skgate: %s %v", d.Decision, d.codes())
	}
}

// A positive verified evaluation signed by the wrong key is refused by skil AND by skgate, whoever the signer is.
func TestForeignSignerOfTheVerifiedEvaluationIsRefused(t *testing.T) {
	c := setupADP(t)
	pkg := c.summarizerPkg()
	ev := c.evaluateADP(pkg, "foreign", c.wrapper, c.pin)
	c.assertGVisor(ev)
	if !ev.v.Positive() {
		t.Fatalf("control evaluation not positive: %+v\n%s", ev.v, ev.verify)
	}
	for name, key := range map[string]ed25519.PrivateKey{"unknown key": c.k.Other, "the evaluation RUNNER key": c.k.Runner, "the skrun receipt key": c.k.Receipt, "the evaluation authorizer key": c.k.Authorizer} {
		forged, err := record.SignVerified(key, *ev.v)
		if err != nil {
			t.Fatal(err)
		}
		em, out, serr, d := c.pipelineAs("notes-summarizer", "foreign", pkg, envJSON(forged))
		if serr == nil || em != nil || !strings.Contains(out, "not a trusted evaluation-verifier key") {
			t.Errorf("%s: skil accepted a verified evaluation of a foreign signer: %v %s", name, serr, out)
		}
		if d.Decision != "DENY" || !d.has("SKGATE-EVALUATION-SIGNATURE-INVALID") {
			t.Errorf("%s: skgate: %s %v", name, d.Decision, d.codes())
		}
	}
	// the genuine one works with the same evidence (control)
	em, out, serr, d := c.pipelineAs("notes-summarizer", "genuine", pkg, ev.veRaw)
	if serr != nil || !em.complete || d.Decision != "ALLOW" {
		t.Fatalf("control failed: %v %s %s %v", serr, out, d.Decision, d.codes())
	}
}

// A verified evaluation for another package, or for another tree of the same package digest, is refused by skil and by skgate.
func TestVerifiedEvaluationOfAnotherDigestIsRefused(t *testing.T) {
	c := setup(t)
	honest := c.pkgFor("honest", "")
	ev, err := c.evaluate(honest, nil, c.tl.skrun, "")
	if err != nil || !ev.res.Verified.Positive() {
		t.Fatalf("%v", err)
	}
	other := c.pkgFor("other", "print-pass")
	if other.PackageDigest == honest.PackageDigest {
		t.Fatal("the control packages must differ")
	}
	// the evaluation of the honest package presented for another package
	em, out, serr, d := c.pipeline("other-package", other, ev.veRaw)
	if serr == nil || em != nil || !strings.Contains(out, "about package") {
		t.Errorf("skil: %v %s", serr, out)
	}
	if d.Decision != "DENY" || !d.has("SKGATE-EVALUATION-SUBJECT-MISMATCH") {
		t.Errorf("skgate: %s %v", d.Decision, d.codes())
	}
	// same package, another tree digest, signed by the REAL verifier key (a key holder lying)
	v := ev.res.Verified
	v.Subject.TreeDigest, v.Subject.ArtifactDigest = "sha256:"+strings.Repeat("9", 64), "sha256:"+strings.Repeat("9", 64)
	lie, err := record.SignVerified(c.k.Verifier, v)
	if err != nil {
		t.Fatal(err)
	}
	em, out, serr, d = c.pipeline("other-tree", honest, envJSON(lie))
	if serr == nil || em != nil || !strings.Contains(out, "about tree") {
		t.Errorf("skil: %v %s", serr, out)
	}
	if d.Decision != "DENY" || !d.has("SKGATE-EVALUATION-SUBJECT-MISMATCH") {
		t.Errorf("skgate: %s %v", d.Decision, d.codes())
	}
}

// Every authorization is single use, at every layer.
func TestReplayedAuthorizationsAreRefused(t *testing.T) {
	c := setup(t)
	pkg := c.pkgFor("honest", "")
	s := testkit.BaselineSpec("spec-author")

	// 1. skeval's Evaluation Authorization: a second run with the same one (same replay ledger) is refused before anything runs
	_ = s
	auth, _ := c.issueEA(pkg)
	replay := t.TempDir()
	if _, err := c.evaluate(pkg, &auth, c.tl.skrun, replay); err != nil {
		t.Fatal(err)
	}
	if _, err := c.evaluate(pkg, &auth, c.tl.skrun, replay); err == nil || !strings.Contains(strings.ToLower(err.Error()), "already used") {
		t.Fatalf("a replayed Evaluation Authorization: %v", err)
	}

	// 2. skrun's own ledger: the twin authorization pays for max_executions executions; the same attempt, and the (max+1)th execution, run nothing
	twin := c.twins[auth.Payload]
	twinFile := filepath.Join(c.dir, "twin.json")
	tb, _ := json.Marshal(twin)
	_ = os.WriteFile(twinFile, tb, 0o600)
	keyFile := filepath.Join(c.dir, "authorizer.pub")
	_ = os.WriteFile(keyFile, []byte(hex.EncodeToString(c.k.Authorizer.Public().(ed25519.PublicKey))), 0o600)
	rkey := filepath.Join(c.dir, "receipt-eval.key")
	_ = os.WriteFile(rkey, []byte(hex.EncodeToString(c.k.Receipt)), 0o600)
	skrunLedger := t.TempDir()
	execEval := func(attempt string) (string, error) {
		ws := t.TempDir()
		return c.try(c.tl.skrun, "exec", "--evaluation", "--evaluation-authorization", twinFile, "--evaluation-key-file", keyFile, "--evaluation-replay-dir", skrunLedger,
			"--runner-key-id", dsse.KeyID(c.k.Runner.Public().(ed25519.PublicKey)), "--environment", testkit.Environment, "--attempt-id", attempt,
			"--artifact-dir", pkg.TreeDir, "--workspace", ws, "--receipt", filepath.Join(ws, "..", attempt+".json"), "--sign-key-file", rkey, "--capture-output",
			"--", c.sh.path, "-c", "echo ran")
	}
	if out, err := execEval("attempt-one"); err != nil {
		t.Fatalf("first execution: %v %s", err, out)
	}
	if out, err := execEval("attempt-one"); err == nil || !strings.Contains(out, "already used") {
		t.Fatalf("the same attempt ran twice: %v %s", err, out)
	}
	for i := 2; i <= 64; i++ {
		if out, err := execEval(fmt.Sprintf("attempt-%d", i)); err != nil {
			t.Fatalf("execution %d: %v %s", i, err, out)
		}
	}
	if out, err := execEval("attempt-65"); err == nil || !strings.Contains(out, "already used") {
		t.Fatalf("the 65th execution of a 64-execution authorization ran: %v %s", err, out)
	}

	// 3. real skrun: an Evaluation Authorization is refused outright by `exec --production`
	// (skrun names the kind it refuses: "this is an Evaluation Authorization, which authorizes an evaluation run ... never a productive execution")
	if out, err := c.runSkrunProduction(pkg, "replay-run", twinFile); err == nil || !strings.Contains(out, "refus") && !strings.Contains(out, "payloadType") && !strings.Contains(out, "signed") &&
		!strings.Contains(out, "never a productive execution") {
		t.Fatalf("skrun --production accepted an evaluation authorization: %v %s", err, out)
	}
}

// Tampering with any signed object is caught by a real verifier.
func TestTamperedRecordsAreRefused(t *testing.T) {
	c := setup(t)
	pkg := c.pkgFor("exfil", "exfil-workspace")
	ev, err := c.evaluate(pkg, nil, c.tl.skrun, "")
	if err != nil {
		t.Fatal(err)
	}
	s := testkit.BaselineSpec("spec-author")

	// 1. Evaluation Record: payload edited after signing -> the independent verifier refuses
	rawRec, _ := json.Marshal(ev.env)
	var recEnv dsse.Envelope
	_ = json.Unmarshal(rawRec, &recEnv)
	pl, _ := base64.StdEncoding.DecodeString(recEnv.Payload)
	edited := bytes.Replace(pl, []byte(`"status":"failed"`), []byte(`"status":"passed"`), 1)
	if bytes.Equal(edited, pl) {
		t.Fatal("no failed status to flip: the control skill did not fail")
	}
	recEnv.Payload = base64.StdEncoding.EncodeToString(edited)
	if _, err := verifyOnly(c, recEnv, s, pkg); err == nil {
		t.Error("the verifier accepted an edited Evaluation Record")
	}
	// 2. the same edit RE-SIGNED by the runner key (a runner that lies): the verifier recomputes and refuses
	forged := *ev.rec
	forged.Tests = append([]record.TestResult(nil), ev.rec.Tests...)
	for i := range forged.Tests {
		if forged.Tests[i].Status == record.StatusFailed {
			forged.Tests[i].Status = record.StatusPassed
			break
		}
	}
	if _, err := verifyOnly(c, testkit.ReSign(t, c.k.Runner, &forged), s, pkg); err == nil {
		t.Error("the verifier accepted a record whose statuses its own runner rewrote")
	}

	// 3. Verified Evaluation: flipping passed=false to true -> skil and skgate refuse (signature)
	vraw := ev.veRaw
	var vEnv dsse.Envelope
	_ = json.Unmarshal(vraw, &vEnv)
	vp, _ := base64.StdEncoding.DecodeString(vEnv.Payload)
	vedited := bytes.Replace(vp, []byte(`"passed":false`), []byte(`"passed":true`), 1)
	if bytes.Equal(vedited, vp) {
		t.Fatal("verified evaluation has no passed=false to flip")
	}
	vEnv.Payload = base64.StdEncoding.EncodeToString(vedited)
	tampered := envJSON(vEnv)
	em, out, serr, d := c.pipeline("tampered-ve", pkg, tampered)
	if serr == nil || em != nil {
		t.Errorf("skil accepted a tampered verified evaluation: %s", out)
	}
	if d.Decision != "DENY" || !d.has("SKGATE-EVALUATION-SIGNATURE-INVALID") {
		t.Errorf("skgate: %s %v", d.Decision, d.codes())
	}

	// 4. Evidence: complete=false -> true after signing: skgate refuses the signature, so complete cannot be forged either
	noEval, _, err := c.emit("forge", pkg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(noEval.file)
	var eEnv dsse.Envelope
	_ = json.Unmarshal(b, &eEnv)
	ep, _ := base64.StdEncoding.DecodeString(eEnv.Payload)
	eedited := bytes.Replace(ep, []byte(`"complete":false`), []byte(`"complete":true`), 1)
	if bytes.Equal(eedited, ep) {
		t.Fatal("evidence has no complete=false to flip")
	}
	eEnv.Payload = base64.StdEncoding.EncodeToString(eedited)
	forgedEvidence := filepath.Join(c.dir, "forged-evidence.json")
	_ = os.WriteFile(forgedEvidence, envJSON(eEnv), 0o600)
	if m := c.admit(pkg, forgedEvidence, nil); m.Decision != "DENY" || !m.has("SKGATE-EVIDENCE-SIGNATURE-INVALID") {
		t.Errorf("forged complete=true evidence: %s %v", m.Decision, m.codes())
	}
}

func verifyOnly(c *chain, env dsse.Envelope, s *spec.Spec, pkg *testkit.Package) (*verifier.Result, error) {
	return verifier.Verify(verifier.Input{Envelope: env, Spec: s, Trust: c.k.Roots(c.t), Policy: verifier.DefaultPolicy(testkit.Environment), ArtifactDir: pkg.TreeDir,
		VerifierKey: c.k.Verifier, Now: time.Now()})
}

// The real skgate issuer refuses what the assurance policy does not allow (all of it before any sandbox exists).
func TestSkgateRefusesToIssueOutsideThePolicy(t *testing.T) {
	c := setup(t)
	pkg := c.pkgFor("honest", "")
	s := testkit.BaselineSpec("spec-author")
	specD, _ := s.Digest()
	suiteD, _ := s.SuitesDigest()
	req := func(mut func(map[string]any)) int {
		m := map[string]any{"run_id": "r-" + strings.ReplaceAll(t.Name(), "/", "-") + fmt.Sprint(len(c.twins)), "task_id": "task-1", "artifact_digest": pkg.TreeDigest, "package_digest": pkg.PackageDigest,
			"spec_digest": specD, "suite_digest": suiteD, "runner_key_id": dsse.KeyID(c.k.Runner.Public().(ed25519.PublicKey)), "artifact_author": "jwt:a", "spec_author": "jwt:b", "workspace_write": true}
		mut(m)
		code, _ := c.post("/api/v1/evaluation-authorizations", issuerTok, m)
		return code
	}
	if code := req(func(m map[string]any) {}); code != 200 {
		t.Fatalf("control: %d", code)
	}
	for name, mut := range map[string]func(map[string]any){
		"unpinned specification": func(m map[string]any) {
			m["spec_digest"] = "sha256:" + strings.Repeat("9", 64)
			m["run_id"] = "r-unpinned"
		},
		"unknown runner key": func(m map[string]any) {
			m["runner_key_id"] = "sha256:" + strings.Repeat("8", 64)
			m["run_id"] = "r-runner"
		},
		"author is spec author": func(m map[string]any) { m["spec_author"] = "jwt:a"; m["run_id"] = "r-authors" },
	} {
		if code := req(mut); code != 403 {
			t.Errorf("%s: skgate answered %d, want 403", name, code)
		}
	}
	// the production authorizer role cannot issue them
	if code, _ := c.post("/api/v1/evaluation-authorizations", authzTok, map[string]any{}); code != 403 {
		t.Errorf("the production authorizer reached the evaluation issuer: %d", code)
	}
}
