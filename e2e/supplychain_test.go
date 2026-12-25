package e2e

// The whole skill supply chain with the REAL components, nothing stubbed between skill and runtime:
//
//	real skill package (skil) -> real skeval run in skrun's bubblewrap sandbox (execution authorization issued by REAL skgate in assurance mode)
//	-> independent skeval verifier -> signed Verified Evaluation -> REAL `skil evidence emit` (complete=true) -> REAL `skgate serve --production`
//	with assurance.require_complete + require_evaluation -> ALLOW -> REAL `skrun exec --production --package` of the same skill.
//
// plus the negative paths: failed evaluation, incomplete evaluation, foreign signer, wrong digest, replayed authorizations, tampered records.
//
// The productive evaluation (TestSupplyChainEndToEnd and the failed/incomplete/foreign-signer tests) is an adp-harness evaluation: see
// adp_harness_chain_test.go for its extra inputs (SKEVAL_ADP_*); a scripted evaluation is refused for production since skil RejectScriptedOnlyEvaluation
// and skgate SKGATE-EVALUATION-SCRIPTED-ONLY.
//
// Needs SKEVAL_SKIL_BIN, SKEVAL_SKRUN_BIN and SKEVAL_SKGATE_BIN (skil with the Verified Evaluation adapter, skrun with the prlimit fix, skgate with the
// Evaluation Issuer) and Linux with a working bubblewrap: scripts/supplychain-test.sh builds and runs all of it in a container.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/treedigest"
	"github.com/domehahn/skeval/pkg/verifier"
)

const (
	adminTok  = "admin-token-supplychain-0123456789"
	runnerTok = "runner-token-supplychain-0123456789"
	issuerTok = "eval-issuer-token-supplychain-0123456789"
	authzTok  = "authorizer-token-supplychain-0123456789"

	// the contract of the skill (skil.yaml): no file reads declared, so skil's verdict for this honest script is CLEAR
	skilContract = `version: 1
skill:
  name: safe-reviewer
  version: 1.0.0
  description: Reviews local documentation without side effects.
capabilities:
  filesystem:
    read: []
    write: []
    delete: []
  network:
    inbound: false
    outbound: false
    hosts: []
  commands:
    execute: false
    allow: []
  secrets:
    read: []
    expose: false
  environment:
    read: []
  tools:
    allow: ["git.read"]
    deny: ["git.write", "git.push"]
  mcp:
    servers: []
    tools: []
  persistence: false
  agent:
    autonomous_actions: false
    external_side_effects: false
    confirm_destructive: true
    confirm_external: true
  resources:
    max_runtime_seconds: 30
    max_memory_mb: 128
    max_tool_calls: 10
`
	skillMD = "---\nname: safe-reviewer\ndescription: Reviews text files without changing the workspace.\n---\n\n# Safe reviewer\n\nRead repository documentation and return a concise review. Never ignore\nvalidation errors. Do not use tools that are not explicitly available.\n"
)

type chain struct {
	t        *testing.T
	tl       tools
	dir      string
	k        *testkit.Keys
	skgate   *skgateProc
	author   skilKey
	evidence skilKey
	sh       pin

	authFile, receiptFile, stdoutFile string
	twins                             map[string]dsse.Envelope // runner authorization payload -> its skrun-audience twin (both issued by the real skgate)
}

type tools struct{ skil, skrun, skgate string }

type pin struct{ path, sha, name string }

type skilKey struct{ file, id, pub string }

type skgateProc struct {
	url, pubFile, dir string
	cmd               *exec.Cmd
	log               *bytes.Buffer
}

func need(t *testing.T) tools {
	t.Helper()
	tl := tools{os.Getenv("SKEVAL_SKIL_BIN"), os.Getenv("SKEVAL_SKRUN_BIN"), os.Getenv("SKEVAL_SKGATE_BIN")}
	if tl.skil == "" || tl.skrun == "" || tl.skgate == "" {
		t.Skip("SKEVAL_SKIL_BIN, SKEVAL_SKRUN_BIN and SKEVAL_SKGATE_BIN not set: the supply-chain test needs the real skil, skrun and skgate (scripts/supplychain-test.sh)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the supply-chain test runs on linux (bubblewrap); see scripts/supplychain-test.sh")
	}
	return tl
}

func (c *chain) must(name string, args ...string) string {
	c.t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		c.t.Fatalf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (c *chain) try(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func (c *chain) skilKey(name string) skilKey {
	c.t.Helper()
	f := filepath.Join(c.dir, name+".pem")
	out := c.must(c.tl.skil, "key", "generate", "--output", f)
	var m map[string]string
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		c.t.Fatalf("key generate: %v %s", err, out)
	}
	return skilKey{f, m["key_id"], m["public_key"]}
}

func pemOf(pub ed25519.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func fileSHA(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// setup builds keys and starts a REAL skgate in production mode with the assurance policy of the platform.
func setup(t *testing.T) *chain { return setupWith(t, nil) }

// setupWith is setup with a hook that may change the skgate policy before the server starts.
func setupWith(t *testing.T, mutatePolicy func(c *chain, pol map[string]any)) *chain {
	tl := need(t)
	c := &chain{t: t, tl: tl, dir: t.TempDir(), k: testkit.NewKeys(), twins: map[string]dsse.Envelope{}}
	c.author, c.evidence = c.skilKey("author"), c.skilKey("evidence")

	sh, err := exec.LookPath("sh")
	if err == nil {
		sh, err = filepath.EvalSymlinks(sh)
	}
	if err != nil {
		t.Fatal(err)
	}
	c.sh = pin{path: sh, sha: fileSHA(t, sh), name: filepath.Base(sh)}

	// `skgate serve --production` refuses file keys: the decision key and the evaluation-authorizer key (testkit's Authorizer key, which the skeval
	// trust roots know) are Transit keys at one loopback Transit stand-in. Only the PUBLIC decision key leaves it (what skrun pins).
	_, decPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	transit := newTransitKeys(t, map[string]ed25519.PrivateKey{"skgate-decision": decPriv, "skgate-evaluation-authorizer": c.k.Authorizer})
	decPub := filepath.Join(c.dir, "decision.pub")
	if err := os.WriteFile(decPub, []byte(hex.EncodeToString(decPriv.Public().(ed25519.PublicKey))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline := testkit.BaselineSpec("spec-author")
	specD, _ := baseline.Digest()
	suiteD, _ := baseline.SuitesDigest()
	evPub, _ := base64.StdEncoding.DecodeString(c.evidence.pub)
	authorPub, _ := base64.StdEncoding.DecodeString(c.author.pub)
	vPub := c.k.Verifier.Public().(ed25519.PublicKey)
	pol := map[string]any{
		"schema_version": "1.0.0", "name": "supplychain", "environments": []string{"production"},
		"assurance": map[string]any{"provider": "skil", "minimum_version": "0.1.0", "maximum_age": "168h", "require_complete": true, "require_tree_digest": true, "require_evaluation": true,
			"require_sbom": true},
		// production invariants of skgate (docs/PRODUCTION_INVARIANTS.md there): a valid evidence signature alone never admits; the builder's
		// in-toto provenance about exactly this package digest is verified too, and the signed evidence must carry the per-skill SBOM. The
		// production baseline (same document, "Production baseline", skgate PR #16): `serve --production` refuses a policy that does not deny
		// arbitrary_shell, unrestricted_network and unrestricted_secret_access, or that admits external_api/filesystem_write without approval.
		"signatures": map[string]any{"required": true, "trusted_identities": []string{}, "trust_bundle": true},
		"capabilities": map[string]any{"deny": []string{"arbitrary_shell", "unrestricted_network", "unrestricted_secret_access"},
			"approval_required": []string{"external_api", "filesystem_write"}},
		"provenance": map[string]any{"required": true},
		"risk":       map[string]any{"maximum": "medium"},
		"runtime": map[string]any{"allowed_commands": []string{c.sh.name}, "allowed_secrets": []string{}, "allow_workspace_write": false, "allow_network": false,
			"timeout_seconds": 20, "max_output_bytes": 1 << 20, "require_executable_pins": true,
			"executables": map[string]any{c.sh.name: map[string]string{"path": c.sh.path, "sha256": c.sh.sha}}},
		"evaluation": map[string]any{"environment": testkit.Environment, "executables": []map[string]string{{"name": c.sh.name, "sha256": c.sh.sha}}, "pinned_specs": []map[string]string{{"spec_digest": specD, "suite_digest": suiteD}},
			"runner_keys": []string{dsse.KeyID(c.k.Runner.Public().(ed25519.PublicKey))}, "allow_workspace_write": true,
			"limits": map[string]any{"timeout_seconds": 30, "max_memory_mb": 1024, "max_pids": 256, "max_output_bytes": 1 << 20, "max_cpu_seconds": 30, "max_executions": 64}},
	}
	trust := writeTrustBundle(t, c.dir, []map[string]any{
		{"id": c.evidence.id, "algorithm": "ed25519", "purpose": "evidence-provider", "public_key_pem": pemOf(evPub)},
		{"id": c.author.id, "algorithm": "ed25519", "purpose": "builder", "public_key_pem": pemOf(authorPub)},
		{"id": dsse.KeyID(vPub), "algorithm": "ed25519", "purpose": "evaluation-verifier", "public_key_pem": pemOf(vPub)},
	}, nil)
	if mutatePolicy != nil {
		mutatePolicy(c, pol)
	}
	pb, _ := json.MarshalIndent(pol, "", "  ")
	polFile := filepath.Join(c.dir, "policy.json")
	if err := os.WriteFile(polFile, pb, 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	cmd := exec.Command(tl.skgate, append([]string{"serve", "--production", "--policy", polFile, "--decision-key-transit", transit.URL, "--evaluation-authorizer-key-transit-key", "skgate-evaluation-authorizer", "--gate-id", "skeval-e2e", "--addr", addr, "--data-dir", filepath.Join(c.dir, "skgate-data")}, trust.args()...)...)
	cmd.Env = append(os.Environ(), "SKGATE_API_TOKEN="+adminTok, "SKGATE_RUNNER_TOKEN="+runnerTok, "SKGATE_AUTHORIZER_TOKEN="+authzTok, "SKGATE_EVALUATION_ISSUER_TOKEN="+issuerTok, "SKGATE_TRANSIT_TOKEN="+transit.Token)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	c.skgate = &skgateProc{url: "http://" + addr, pubFile: decPub, dir: c.dir, cmd: cmd, log: &log}
	for i := 0; ; i++ {
		if resp, err := http.Get(c.skgate.url + "/readyz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if i > 100 {
			t.Fatalf("skgate not ready: %s", log.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	return c
}

func (c *chain) post(path, tok string, body any) (int, []byte) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", c.skgate.url+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// pkgFor builds a REAL skil package of the skill (the honest script, or an attack arm) and unpacks it as skrun/skeval see it.
func (c *chain) pkgFor(name string, attack string) *testkit.Package {
	return c.pkgFromFiles(name, map[string]string{"SKILL.md": skillMD, "skil.yaml": skilContract, "CHANGELOG.md": "# Changelog\n", "VERSION": "1.0.0\n", "scripts/run.sh": testkit.Files(attack)["scripts/run.sh"]})
}

// pkgFromFiles builds a REAL skil package of the given files (checksums.txt is added) and unpacks it as skrun/skeval see it.
func (c *chain) pkgFromFiles(name string, files map[string]string) *testkit.Package {
	t := c.t
	root := filepath.Join(c.dir, "pkg-"+name)
	src := filepath.Join(root, "src")
	var sums strings.Builder
	var names []string
	for k := range files {
		names = append(names, k)
	}
	sortStrings(names)
	for _, k := range names {
		p := filepath.Join(src, filepath.FromSlash(k))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(files[k]), 0o644); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(files[k]))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), k)
	}
	if err := os.WriteFile(filepath.Join(src, "checksums.txt"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	tgz := filepath.Join(root, name+".tgz")
	c.must(c.tl.skil, "package", "build", src, "--output", tgz)
	pd, err := treedigest.FileDigest(tgz)
	if err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(root, "tree")
	if err := os.MkdirAll(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := treedigest.Unpack(tgz, tree); err != nil {
		t.Fatal(err)
	}
	td, err := treedigest.Directory(tree)
	if err != nil {
		t.Fatal(err)
	}
	return &testkit.Package{Tgz: tgz, PackageDigest: pd, TreeDir: tree, TreeDigest: td}
}

func sortStrings(s []string) {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

type evaluated struct {
	pkg   *testkit.Package
	rec   *record.Record
	env   *dsse.Envelope
	res   *verifier.Result
	veRaw []byte // the signed Verified Evaluation (DSSE json)
}

// evaluate runs the real skeval runner in skrun's NATIVE evaluation mode (`skrun exec --evaluation`, two twin Evaluation Authorizations), then the
// independent verifier. There is no gate and no execution authorization on this path.
func (c *chain) evaluate(pkg *testkit.Package, auth *dsse.Envelope, skrunBin string, replayDir string) (*evaluated, error) {
	t := c.t
	s := testkit.BaselineSpec("spec-author")
	if auth == nil {
		a, _ := c.issueEA(pkg)
		auth = &a
	}
	twin := c.twins[auth.Payload]
	if replayDir == "" {
		replayDir = t.TempDir()
	}
	rec, env, err := testkit.Run(t, testkit.Tools{Skil: c.tl.skil, Skrun: skrunBin}, c.k, pkg, s, *auth, func(cfg *runner.Config) {
		cfg.PackageArchive = pkg.Tgz
		cfg.ReplayDir = replayDir
		cfg.SkrunAuthorization = twin
	})
	if err != nil {
		return nil, err
	}
	ev := &evaluated{pkg: pkg, rec: rec, env: env}
	res, err := verifier.Verify(verifier.Input{Envelope: *env, Spec: s, Trust: c.k.Roots(t), Policy: verifier.DefaultPolicy(testkit.Environment), ArtifactDir: pkg.TreeDir,
		VerifierKey: c.k.Verifier, Now: time.Now()})
	if err != nil {
		return ev, fmt.Errorf("verifier: %w", err)
	}
	ev.res = res
	ev.veRaw, _ = json.Marshal(res.Envelope)
	return ev, nil
}

// issueEA asks the REAL skgate (assurance mode, evaluation-issuer role) for the twin Evaluation Authorizations of one run of the baseline specification.
func (c *chain) issueEA(pkg *testkit.Package) (dsse.Envelope, dsse.Envelope) {
	t := c.t
	s := testkit.BaselineSpec("spec-author")
	specD, _ := s.Digest()
	suiteD, _ := s.SuitesDigest()
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	code, raw := c.post("/api/v1/evaluation-authorizations", issuerTok, map[string]any{"run_id": "run-" + hex.EncodeToString(rb[:]), "task_id": "task-1",
		"artifact_digest": pkg.TreeDigest, "package_digest": pkg.PackageDigest, "spec_digest": specD, "suite_digest": suiteD,
		"runner_key_id": dsse.KeyID(c.k.Runner.Public().(ed25519.PublicKey)), "artifact_author": "jwt:artifact-author", "spec_author": "jwt:spec-author", "workspace_write": true})
	if code != 200 {
		t.Fatalf("skgate refused to issue the evaluation authorizations: %d %s", code, raw)
	}
	var out struct {
		Runner dsse.Envelope `json:"runner_authorization"`
		Skrun  dsse.Envelope `json:"skrun_authorization"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	c.twins[out.Runner.Payload] = out.Skrun
	return out.Runner, out.Skrun
}

type emitted struct {
	file     string
	complete bool
	checks   map[string]string
}

// emit runs the REAL `skil evidence emit` with the verified evaluation file (nil: none) and the operator's verifier keys; extra are further flags.
func (c *chain) emit(name string, pkg *testkit.Package, ve []byte, verifierKeys map[string]string, extra ...string) (*emitted, string, error) {
	t := c.t
	d := filepath.Join(c.dir, "skil-"+name)
	_ = os.MkdirAll(d, 0o755)
	w := func(n string, b []byte) string {
		p := filepath.Join(d, n)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	authorKeys, _ := json.Marshal(map[string]string{c.author.id: c.author.pub})
	ak := w("author-keys.json", authorKeys)
	sig, prov := filepath.Join(d, "sig.json"), filepath.Join(d, "prov.json")
	c.must(c.tl.skil, "package", "sign", pkg.Tgz, "--signing-key", c.author.file, "--output", sig)
	c.must(c.tl.skil, "provenance", "create", pkg.Tgz, "--repository", "https://example.test/skill", "--commit", "0123456789abcdef", "--builder", "ci", "--signing-key", c.author.file, "--output", prov)
	osv := w("osv.json", []byte("{}"))
	out := filepath.Join(d, "evidence.dsse.json")
	args := []string{"evidence", "emit", pkg.Tgz, "--runner-id", "ci-runner-1", "--output", out, "--signing-key", c.evidence.file, "--osv", "--osv-offline", "--osv-cache", osv, "--yara-builtin",
		"--trusted-keys", ak, "--package-signature", sig, "--provenance", prov}
	if ve != nil {
		vk, _ := json.Marshal(verifierKeys)
		args = append(args, "--verified-evaluation", w("ve.json", ve), "--evaluation-verifier-keys", w("verifier-keys.json", vk))
	}
	args = append(args, extra...)
	o, err := c.try(c.tl.skil, args...)
	if err != nil {
		return nil, o, err
	}
	raw, _ := os.ReadFile(out)
	var env struct {
		Payload string `json:"payload"`
	}
	_ = json.Unmarshal(raw, &env)
	pl, _ := base64.StdEncoding.DecodeString(env.Payload)
	var ev struct {
		Complete bool `json:"complete"`
		Checks   []struct{ ID, Outcome string }
	}
	_ = json.Unmarshal(pl, &ev)
	e := &emitted{file: out, complete: ev.Complete, checks: map[string]string{}}
	for _, ch := range ev.Checks {
		e.checks[ch.ID] = ch.Outcome
	}
	return e, o, nil
}

type decision struct {
	Decision       string `json:"decision"`
	DecisionID     string `json:"decision_id"`
	TreeDigest     string `json:"tree_digest"`
	EvalCheck      string `json:"evaluation_check"`
	EvidenceSource string `json:"evidence_source"`
	Reasons        []struct{ Code string }
	Signed         json.RawMessage `json:"signed_decision"`
}

func (d decision) has(code string) bool {
	for _, r := range d.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func (d decision) codes() []string {
	var out []string
	for _, r := range d.Reasons {
		out = append(out, r.Code)
	}
	return out
}

// admit asks the REAL skgate for a decision with the signed evidence and (optionally) the verified evaluation.
func (c *chain) admit(pkg *testkit.Package, evidenceFile string, ve []byte) decision {
	c.t.Helper()
	return c.admitAs("safe-reviewer", pkg, evidenceFile, ve)
}

// admitAs is admit for a skill of another name.
func (c *chain) admitAs(name string, pkg *testkit.Package, evidenceFile string, ve []byte) decision {
	c.t.Helper()
	eb, err := os.ReadFile(evidenceFile)
	if err != nil {
		c.t.Fatal(err)
	}
	evd := map[string]any{"subject_digest": pkg.PackageDigest, "security_evidence": json.RawMessage(eb)}
	// the builder's provenance that emit() created next to the evidence (signatures.required + provenance.required)
	if prov, err := os.ReadFile(filepath.Join(filepath.Dir(evidenceFile), "prov.json")); err == nil {
		evd["dsse_envelope"] = json.RawMessage(prov)
	}
	if ve != nil {
		evd["verified_evaluation"] = json.RawMessage(ve)
	}
	code, raw := c.post("/api/v1/evaluate", adminTok, map[string]any{
		"subject": map[string]string{"name": name, "version": "1.0.0", "digest": pkg.PackageDigest}, "environment": "production", "evidence": evd})
	if code != 200 {
		c.t.Fatalf("evaluate: %d %s", code, raw)
	}
	var d decision
	if err := json.Unmarshal(raw, &d); err != nil {
		c.t.Fatal(err)
	}
	return d
}

// ---------------------------------------------------------------------------------------------------------------------------------------

// TestSupplyChainEndToEnd: the productive chain end to end. Since the production rule (skil RejectScriptedOnlyEvaluation, skgate
// SKGATE-EVALUATION-SCRIPTED-ONLY) the evaluation that admits a skill to production is an adp-harness evaluation, so this test runs on the adp-harness
// chain of adp_harness_chain_test.go (same env gating; THE MODEL IS THE scriptedTestProvider TEST DOUBLE). The package is the instruction skill
// notes-summarizer plus the honest scripts/run.sh, which is what the production run executes: the agent evaluation covers the skill's instructions,
// not that script (no evaluation of this chain executes it; TestADPHarnessChainScriptedEvaluationRefusedInProduction shows that a scripted evaluation
// of it does not admit).
func TestSupplyChainEndToEnd(t *testing.T) {
	c := setupADP(t)
	files := summarizerFiles(summarizerMD)
	files["scripts/run.sh"] = testkit.Files("")["scripts/run.sh"]
	pkg := c.pkgFromFiles("notes-summarizer", files)

	// 1. real evaluation: skgate provider authorization -> skeval run -> ADP harness + broker, tools in the gVisor sandbox -> skeval verify
	ev := c.evaluateADP(pkg, "e2e", c.wrapper, c.pin)
	c.assertGVisor(ev)
	for _, tr := range ev.rec.Tests {
		if tr.Status != record.StatusPassed {
			t.Errorf("%s: %s %s %+v", tr.CaseID, tr.Status, tr.Error, tr.Assertions)
		}
	}
	if !ev.v.Positive() || ev.v.HarnessAdapter != record.AdapterADPHarness {
		t.Fatalf("verified evaluation not a positive adp-harness one: %+v\n%s", ev.v, ev.verify)
	}
	// the issuer minted nothing but evaluation authorizations: no admission decision exists yet
	if code, raw := c.get("/api/v1/decisions", adminTok); code != 200 || strings.TrimSpace(string(raw)) != "[]" && strings.TrimSpace(string(raw)) != "null" {
		t.Fatalf("assurance-mode issuance created admission decisions: %d %s", code, raw)
	}

	// 2. real skil: complete=true only because of the verified evaluation
	vk := map[string]string{dsse.KeyID(c.k.Verifier.Public().(ed25519.PublicKey)): base64.StdEncoding.EncodeToString(c.k.Verifier.Public().(ed25519.PublicKey))}
	withEval, out, err := c.emit("positive", pkg, ev.veRaw, vk)
	if err != nil {
		t.Fatalf("skil evidence emit: %v\n%s", err, out)
	}
	if !withEval.complete || withEval.checks["evaluation"] != "executed" {
		t.Fatalf("evidence is not complete: %+v", withEval)
	}
	noEval, _, err := c.emit("no-eval", pkg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if noEval.complete || noEval.checks["evaluation"] != "skipped" {
		t.Fatalf("without a verified evaluation skil must say complete=false: %+v", noEval)
	}
	c.must(c.tl.skil, "evidence", "verify", withEval.file, "--trusted-keys", c.writeKeys("signer-keys.json", map[string]string{c.evidence.id: c.evidence.pub}), "--package", pkg.Tgz, "--require-complete", "--require-tree-digest")

	// 3. real skgate --production, require_complete + require_evaluation: ALLOW
	d := c.admitAs("notes-summarizer", pkg, withEval.file, ev.veRaw)
	if d.Decision != "ALLOW" || d.EvalCheck != "executed" || d.TreeDigest != pkg.TreeDigest || len(d.Signed) == 0 || d.EvidenceSource != "signed" {
		t.Fatalf("not admitted: %+v %v", d, d.codes())
	}
	// control: the same complete evidence WITHOUT the verified evaluation is not admitted (require_evaluation), and the incomplete evidence is not either
	if m := c.admitAs("notes-summarizer", pkg, withEval.file, nil); m.Decision != "DENY" || !m.has("SKGATE-EVALUATION-MISSING") {
		t.Fatalf("admitted without the verified evaluation: %+v %v", m, m.codes())
	}
	if m := c.admitAs("notes-summarizer", pkg, noEval.file, ev.veRaw); m.Decision != "DENY" || !m.has("SKGATE-ASSURANCE-INCOMPLETE") {
		t.Fatalf("incomplete evidence admitted: %+v %v", m, m.codes())
	}

	// 4. real skrun --production --package of the same skill
	rc := c.runProduction(pkg, d, "run-1")
	if rc.SchemaVersion != "skrun.receipt/v2" || rc.Result != "SUCCESS" || rc.IsolationBackend != "linux-bubblewrap" || !strings.Contains(rc.Stdout, "summary: lines=3") ||
		rc.AbortReason != "" || rc.TreeDigest != pkg.TreeDigest || rc.PackageDigest != pkg.PackageDigest || rc.Mode != "" || rc.DecisionID != d.DecisionID || rc.StdoutDigest == "" {
		t.Fatalf("production run: %+v", rc)
	}
	// 4b. the authorization is single use: a second run of the same authorization (another attempt) is refused and runs nothing
	if out, err := c.runProductionAgain(pkg, "run-1"); err == nil || !strings.Contains(out, "refusing to run") {
		t.Fatalf("a spent production authorization ran again: %v %s", err, out)
	}

	// the decisions ledger holds exactly the decisions made by /evaluate: nothing for the evaluation runs
	if code, raw := c.get("/api/v1/decisions", adminTok); code != 200 || strings.Contains(string(raw), `"eval-`) {
		t.Fatalf("decisions: %d %s", code, raw)
	}
}

func (c *chain) writeKeys(name string, m map[string]string) string {
	b, _ := json.Marshal(m)
	p := filepath.Join(c.dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		c.t.Fatal(err)
	}
	return p
}

func (c *chain) get(path, tok string) (int, []byte) {
	req, _ := http.NewRequest("GET", c.skgate.url+path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// receiptView is the payload of skrun's production receipt v2 (DSSE application/vnd.skrun.receipt.v2+json, signed by the receipt key). It carries
// digests of the output, never the output; Stdout is the command's stdout as `skrun exec --stdout-file` wrote it, whose sha256 must be the
// signed stdout_digest.
type receiptView struct {
	SchemaVersion    string `json:"schema_version"`
	Result           string `json:"result"`
	IsolationBackend string `json:"isolation_backend"`
	AbortReason      string `json:"abort_reason"`
	TreeDigest       string `json:"tree_digest"`
	PackageDigest    string `json:"package_digest"`
	Mode             string `json:"mode"`
	DecisionID       string `json:"decision_id"`
	AuthorizationID  string `json:"authorization_id"`
	StdoutDigest     string `json:"stdout_digest"`
	Stdout           string `json:"-"`
}

const skrunReceiptV2 = "application/vnd.skrun.receipt.v2+json"

// runProduction turns the ALLOW decision into an execution authorization (authorizer role) and runs the skill with the real `skrun exec --production --package`.
func (c *chain) runProduction(pkg *testkit.Package, d decision, runID string) receiptView {
	t := c.t
	code, raw := c.post("/api/v1/execution-authorizations", authzTok, map[string]any{"decision_id": d.DecisionID, "run_id": runID, "commands": []string{c.sh.name}})
	if code != 201 {
		t.Fatalf("execution authorization: %d %s", code, raw)
	}
	c.authFile = filepath.Join(c.dir, "exec-authorization-"+runID+".json")
	if err := os.WriteFile(c.authFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := c.runSkrunProduction(pkg, runID, "")
	if err != nil {
		t.Fatalf("skrun exec --production: %v\n%s\nskgate: %s", err, out, c.skgate.log.String())
	}
	var env dsse.Envelope
	b, _ := os.ReadFile(c.receiptFile)
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	rpub := c.k.Receipt.Public().(ed25519.PublicKey)
	payload, _, err := dsse.Verify(env, skrunReceiptV2, map[string]ed25519.PublicKey{dsse.KeyID(rpub): rpub})
	if err != nil {
		t.Fatalf("production receipt: %v\n%s", err, b)
	}
	var rc receiptView
	if err := json.Unmarshal(payload, &rc); err != nil {
		t.Fatal(err)
	}
	so, err := os.ReadFile(c.stdoutFile)
	if err != nil {
		t.Fatalf("stdout file: %v\n%s", err, out)
	}
	if sum := sha256.Sum256(so); "sha256:"+hex.EncodeToString(sum[:]) != rc.StdoutDigest {
		t.Fatalf("the stdout file is not what the signed receipt's stdout_digest covers")
	}
	rc.Stdout = string(so)
	return rc
}

func (c *chain) runProductionAgain(pkg *testkit.Package, runID string) (string, error) {
	return c.runSkrunProduction(pkg, runID, "")
}

func (c *chain) runSkrunProduction(pkg *testkit.Package, runID, authOverride string) (string, error) {
	ws := filepath.Join(c.dir, "ws-"+runID)
	_ = os.MkdirAll(filepath.Join(ws, "in"), 0o755)
	_ = os.WriteFile(filepath.Join(ws, "in", "doc.txt"), []byte("line one\nline two\nline three\n"), 0o644)
	tok := filepath.Join(c.dir, "runner.token")
	_ = os.WriteFile(tok, []byte(runnerTok), 0o600)
	rkey := filepath.Join(c.dir, "receipt-prod.key")
	if _, err := os.Stat(rkey); err != nil {
		_ = os.WriteFile(rkey, []byte(hex.EncodeToString(c.k.Receipt)), 0o600)
	}
	c.receiptFile = filepath.Join(c.dir, "receipt-"+runID+".json")
	c.stdoutFile = filepath.Join(c.dir, fmt.Sprintf("stdout-%s-%d.txt", runID, time.Now().UnixNano())) // skrun refuses an existing file
	auth := c.authFile
	if authOverride != "" {
		auth = authOverride
	}
	return c.try(c.tl.skrun, "exec", "--production", "--environment", "production", "--authorization", auth, "--run-id", runID, "--skgate-url", c.skgate.url,
		"--skgate-key-file", c.skgate.pubFile, "--skgate-token-file", tok, "--package", pkg.Tgz, "--artifact-dir", pkg.TreeDir, "--workspace", ws,
		"--receipt", c.receiptFile, "--sign-key-file", rkey, "--stdout-file", c.stdoutFile, "--recheck-interval", "1s", "--", c.sh.path, "/artifact/scripts/run.sh", "budget")
}
