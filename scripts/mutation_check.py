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
    # cycle 2: native evaluation mode (skrun exec --evaluation) is the only mode; the verifier refuses everything else
    ("verifier: non-native bridge accepted", "pkg/verifier/verifier.go", "if !in.Policy.AllowNonNativeEvaluationMode && rec.Isolation.Bridge != sandbox.BridgeNative {", "if false {", "./pkg/verifier ./pkg/runner", False),
    ("verifier: skrun authorization is not the twin (same id accepted)", "pkg/verifier/verifier.go", "sea.Payload.AuthorizationID == ea.Payload.AuthorizationID || ", "", "./pkg/verifier", False),
    ("verifier: skrun authorization capabilities may differ from the runner's", "pkg/verifier/verifier.go", "|| !reflect.DeepEqual(sea.Payload.Capabilities, ea.Payload.Capabilities) {", "{", "./pkg/verifier", False),
    ("verifier: skrun authorization signer purpose not checked", "pkg/verifier/verifier.go", "Now: start, Trusted: in.Trust.Keys(trust.PurposeAuthorizer),\n\t\t})\n\t\tif err != nil {\n\t\t\treturn nil, refuse(\"skrun authorization", "Now: start, Trusted: in.Trust.Keys(trust.PurposeRunner),\n\t\t})\n\t\tif err != nil {\n\t\t\treturn nil, refuse(\"skrun authorization", "./pkg/verifier", False),
    ("verifier: execution budget not enforced", "pkg/verifier/verifier.go", "if n := len(rec.Tests); n > ea.Payload.Capabilities.Limits.MaxExecutions {", "if false {", "./pkg/verifier", False),
    ("verifier: skrun receipt mode not checked", "pkg/verifier/verifier.go", 'if rc.Mode != "evaluation" || rc.EvaluationAuthorizationID != rec.Isolation.SkrunAuthorizationID || rc.EvaluationAuthorizationDigest != rec.Isolation.SkrunAuthorizationDigest {', "if false {", "./pkg/verifier", False),
    ("runner: execution budget not enforced", "pkg/runner/runner.go", "if nCases > caps.Limits.MaxExecutions {", "if false {", "./pkg/runner", False),
    ("sandbox: bridge is not the native one", "pkg/sandbox/skrun.go", "func (s *Skrun) Bridge() string { return BridgeNative }", 'func (s *Skrun) Bridge() string { return "skrun-production-envelope" }', "./pkg/sandbox ./pkg/verifier ./pkg/runner", False),
    ("sandbox: authorization without pins accepted", "pkg/sandbox/skrun.go", "case len(j.Grant.Executables) == 0:", "case false:", "./pkg/sandbox", False),
    ("sandbox: an unpinned binary accepted", "pkg/sandbox/skrun.go", "case !pinnedExecutable(j.Grant.Executables, rc.ExecutablePath, rc.ExecutableSHA256):", "case false:", "./pkg/sandbox", False),
    ("sandbox: more processes than allowed accepted", "pkg/sandbox/skrun.go", "rc.ResourceUsage.PeakPIDs > int64(j.Grant.MaxPIDs):", "false:", "./pkg/sandbox", False),
    ("verifier: unknown harness adapter accepted", "pkg/verifier/verifier.go", "if rec.Model.Adapter != record.AdapterScripted && rec.Model.Adapter != record.AdapterStandIn {", "if false {", "./pkg/verifier", False),
    ("verifier: the adapter label is not carried into the verified evaluation", "pkg/verifier/verifier.go", "HarnessAdapter: rec.Model.Adapter, Counts: sum.Counts,", "HarnessAdapter: record.AdapterScripted, Counts: sum.Counts,", "./pkg/verifier", False),
    ("sandbox: start beacon not required", "pkg/sandbox/skrun.go", 'case !strings.HasPrefix(rc.Stdout, nonce+"\\n"):', "case false:", "./pkg/sandbox", False),
    ("sandbox: receipt artifact/policy binding not checked", "pkg/sandbox/skrun.go", "case rc.ArtifactDigest != j.ArtifactDigest || rc.PolicyDigest != polDigest:", "case false:", "./pkg/sandbox", False),
    ("sandbox: insecure backend accepted", "pkg/sandbox/skrun.go", 'case rc.IsolationBackend == "" || rc.IsolationBackend == "process-dev":', "case false:", "./pkg/sandbox", False),
    ("sandbox: production environment accepted", "pkg/sandbox/skrun.go", 'if !strings.HasPrefix(s.Environment, "assurance-") {', "if false {", "./pkg/sandbox", False),
    # combined: the gate authorizes network AND the adapter does not refuse it; only the real sandbox + listener observation can notice
]


def run(sel, linux):
    if linux:
        import os
        cmd = [os.environ.get("SKEVAL_LINUX_TEST", str(ROOT / "scripts" / "linux-test.sh"))] + sel.split()
    else:
        cmd = ["go", "test", "-count=1"] + sel.split()
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-400:]


def main():
    # a killed run (timeout, coordinator) must still restore the mutated file: turn SIGTERM/SIGHUP into an exception so the finally blocks run
    import signal
    for sg in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sg, lambda *a: sys.exit(143))
    base_rc = {}
    killed = survived = skipped = 0
    for name, f, old, new, sel, linux_only in M:
        if linux_only and not LINUX:
            print(f"SKIP     {name}  (needs --linux)")
            skipped += 1
            continue
        edits = f if isinstance(f, list) else [(f, old, new)]
        saved = {}
        broken = False
        for ef, eo, _ in edits:
            saved[ef] = (ROOT / ef).read_bytes()
            if saved[ef].decode().count(eo) != 1:
                print(f"BROKEN   {name}: pattern occurs {saved[ef].decode().count(eo)} times in {ef}")
                broken = True
        if broken:
            survived += 1
            continue
        try:
            for ef, eo, en in edits:
                (ROOT / ef).write_text((ROOT / ef).read_text().replace(eo, en))
            rc, tail = run(sel, linux_only)
        finally:
            for ef, b in saved.items():
                (ROOT / ef).write_bytes(b)
        if rc != 0:
            print(f"KILLED   {name}")
            killed += 1
        else:
            print(f"SURVIVED {name}  <-- the tests did not notice")
            survived += 1
    print(f"\nkilled={killed} survived={survived} skipped={skipped}")
    sys.exit(1 if survived else 0)


main()
