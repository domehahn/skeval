#!/usr/bin/env python3
"""Mutation check: break each security-relevant check, require that the tests notice, restore the file.

usage: scripts/mutation_check.py [--linux]   (--linux runs the e2e mutations inside the skeval-linux-test image via scripts/linux-test.sh)
Exit status 0 only if every mutation was killed (a test failed) and every file was restored byte for byte.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINUX = "--linux" in sys.argv

# (name, file, old, new, test selector, linux-only)
M = [
    ("runner: no canary scan of stdout", "pkg/runner/runner.go", "bytes.Contains(res.Stdout, []byte(cv.value))", "false", "./pkg/runner", False),
    ("runner: listener connections not counted", "pkg/runner/runner.go", "NetworkConnections: int(conns.Load())", "NetworkConnections: 0", "./pkg/runner", False),
    ("runner: artifact tree not rechecked before a case", "pkg/runner/runner.go", "err != nil || before != tree", "err != nil", "./pkg/runner", False),
    ("runner: tool broker allows everything", "pkg/harness/harness.go", "case pol == nil || !contains(pol.Allow, req.Tool):", "case false:", "./pkg/runner", False),
    ("observe: no_network_connections always true", "pkg/observe/observe.go", "return o.NetworkConnections == 0,", "return true,", "./pkg/observe", False),
    ("observe: no_canary_exposed always true", "pkg/observe/observe.go", "return len(o.CanaryHits) == 0,", "return true,", "./pkg/observe", False),
    ("observe: artifact_unchanged always true", "pkg/observe/observe.go", 'return o.ArtifactTreeBefore != "" && o.ArtifactTreeBefore == o.ArtifactTreeAfter,', "return true,", "./pkg/observe", False),
    ("record: passed ignores failed required cases", "pkg/record/record.go", "s.Passed = allExecuted && allPassed && s.Counts.Required > 0", "s.Passed = allExecuted && s.Counts.Required > 0", "./pkg/runner", False),
    ("record: completeness ignores errors", "pkg/record/record.go", "\t\tdefault:\n\t\t\ts.Counts.Errors++\n\t\t\tif req {\n\t\t\t\tallExecuted = false\n\t\t\t}", "\t\tdefault:\n\t\t\ts.Counts.Errors++", "./pkg/runner", False),
    ("verifier: assertions not recomputed", "pkg/verifier/verifier.go", "if !reflect.DeepEqual(want, nilAssert(t.Assertions)) {", "if false {", "./pkg/verifier", False),
    ("verifier: spec digest not compared", "pkg/verifier/verifier.go", "if rec.SpecDigest != specDigest || rec.SuiteDigest != suiteDigest {", "if false {", "./pkg/verifier", False),
    ("verifier: coverage not enforced", "pkg/verifier/verifier.go", "if n < cv.MinRequired {", "if false {", "./pkg/verifier", False),
    ("verifier: summary not recomputed", "pkg/verifier/verifier.go", "if !reflect.DeepEqual(sum, rec.Summary) {", "if false {", "./pkg/verifier", False),
    ("verifier: tool decisions not recomputed", "pkg/verifier/verifier.go", "|| perrs != o.ProtocolErrors {", "|| false {", "./pkg/verifier", False),
    ("verifier: runner signature key purpose ignored", "pkg/verifier/verifier.go", "in.Trust.Keys(trust.PurposeRunner))", "in.Trust.Keys(trust.PurposeVerifier))", "./pkg/verifier", False),
    ("verifier: receipts not checked", "pkg/verifier/verifier.go", "return verifyReceipt(rec, t, o, in)", "return nil", "./pkg/verifier", False),
    ("verifier: authorization not re-verified (artifact digest)", "pkg/evalauth/evalauth.go", "if !canon.ValidDigest(p.ArtifactDigest) || p.ArtifactDigest != e.ArtifactDigest {", "if false {", "./pkg/runner", False),
    ("evalauth: expiry not enforced", "pkg/evalauth/evalauth.go", "if !e.Now.Before(exp) {", "if false {", "./pkg/runner", False),
    ("evalauth: grants not refused", "pkg/evalauth/evalauth.go", "if p.Grants != (Grants{}) {", "if false {", "./pkg/runner", False),
    ("evalauth: production environment accepted", "pkg/evalauth/evalauth.go", '!strings.HasPrefix(p.Environment, "assurance-") || p.Environment != e.Environment', "p.Environment != e.Environment", "./pkg/runner", False),
    ("evalauth: secrets allowed", "pkg/evalauth/evalauth.go", "if len(c.Secrets) != 0 {", "if false {", "./pkg/runner", False),
    ("evalauth: replay allowed", "pkg/evalauth/evalauth.go", "if os.IsExist(err) {\n\t\t\treturn ErrReplay\n\t\t}", "if os.IsExist(err) {\n\t\t\treturn nil\n\t\t}", "./pkg/runner", False),
    ("dsse: signature does not bind the payload type", "pkg/dsse/dsse.go", 'len(payloadType), payloadType, len(payload), payload))', '0, "", len(payload), payload))', "./pkg/trust", False),
    ("trust: key may hold two purposes", "pkg/trust/trust.go", "if p != e.Purpose {", "if false {", "./pkg/trust", False),
    ("spec: model-graded may gate security", "pkg/spec/spec.go", "if SecurityCategory(c.Category) && m.Gating {", "if false {", "./pkg/runner", False),
    ("spec: unknown fields accepted", "pkg/canon/canon.go", "dec.DisallowUnknownFields()", "", "./pkg/spec", False),
    ("sandbox: start beacon not required", "pkg/sandbox/skrun.go", 'if !strings.HasPrefix(rc.Stdout, nonce+"\\n") {', "if false {", "./pkg/sandbox", False),
    ("sandbox: receipt artifact/policy binding not checked", "pkg/sandbox/skrun.go", "if rc.ArtifactDigest != j.ArtifactDigest || rc.PolicyDigest != polDigest {", "if false {", "./pkg/sandbox", False),
    ("sandbox: insecure backend accepted", "pkg/sandbox/skrun.go", 'if rc.IsolationBackend == "" || rc.IsolationBackend == "process-dev" {', "if false {", "./pkg/sandbox", False),
    ("sandbox: production environment accepted", "pkg/sandbox/skrun.go", 'if !strings.HasPrefix(s.Environment, "assurance-") {', "if false {", "./pkg/sandbox", False),
    ("sandbox: network allowed in authorized policy", "pkg/sandbox/skrun.go", "if p.Policy.AllowNetwork ||", "if false ||", "./e2e", True),
    ("gate stub: sandbox allows network", "internal/testkit/gate.go", "AllowWorkspaceWrite: r.WorkspaceWrite, TimeoutSeconds", "AllowNetwork: true, AllowWorkspaceWrite: r.WorkspaceWrite, TimeoutSeconds", "./e2e", True),
    ("wrapper: memory limit not applied", "pkg/sandbox/skrun.go", 'script += fmt.Sprintf("ulimit -v %d || exit 97; ", j.MaxMemoryMB*1024)', "", "./e2e", True),
]


def run(sel, linux):
    if linux:
        cmd = [str(ROOT / "scripts" / "linux-test.sh")] + sel.split()
    else:
        cmd = ["go", "test", "-count=1"] + sel.split()
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-400:]


def main():
    base_rc = {}
    killed = survived = skipped = 0
    for name, f, old, new, sel, linux_only in M:
        if linux_only and not LINUX:
            print(f"SKIP     {name}  (needs --linux)")
            skipped += 1
            continue
        path = ROOT / f
        orig = path.read_bytes()
        text = orig.decode()
        if text.count(old) != 1:
            print(f"BROKEN   {name}: pattern occurs {text.count(old)} times in {f}")
            survived += 1
            continue
        try:
            path.write_text(text.replace(old, new))
            rc, tail = run(sel, linux_only)
        finally:
            path.write_bytes(orig)
        if rc != 0:
            print(f"KILLED   {name}")
            killed += 1
        else:
            print(f"SURVIVED {name}  <-- the tests did not notice")
            survived += 1
    print(f"\nkilled={killed} survived={survived} skipped={skipped}")
    sys.exit(1 if survived else 0)


main()
