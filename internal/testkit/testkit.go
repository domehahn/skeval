// Package testkit builds the fixtures of the end-to-end tests: keys, trust roots, authorizations, a REAL skil-built package and the baseline
// evaluation specification. It is test support only and is not part of any shipped binary.
package testkit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/sandbox"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/treedigest"
	"github.com/domehahn/skeval/pkg/trust"
)

const Environment = "assurance-test"

type Keys struct {
	Authorizer, Runner, Verifier, Receipt, Assurance, Other ed25519.PrivateKey
	// Attestor stands in for the ADP provider service's model-provider-attestation key.
	Attestor ed25519.PrivateKey
}

func gen() ed25519.PrivateKey {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return k
}

func NewKeys() *Keys {
	return &Keys{Authorizer: gen(), Runner: gen(), Verifier: gen(), Receipt: gen(), Assurance: gen(), Other: gen(), Attestor: gen()}
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func (k *Keys) Roots(t testing.TB) *trust.Roots {
	b, _ := json.Marshal(map[string]any{"keys": []trust.Entry{
		trust.MakeEntry(pub(k.Authorizer), trust.PurposeAuthorizer, "skgate-assurance"),
		trust.MakeEntry(pub(k.Runner), trust.PurposeRunner, "runner-1"),
		trust.MakeEntry(pub(k.Verifier), trust.PurposeVerifier, "verifier-1"),
		trust.MakeEntry(pub(k.Receipt), trust.PurposeRuntimeReceipt, "skrun-runtime-1"),
		trust.MakeEntry(pub(k.Attestor), trust.PurposeModelAttestation, "adp-provider-service"),
	}})
	r, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Tools locates the real binaries; tests that need them skip loudly when they are not configured.
type Tools struct{ Skil, Skrun string }

func RequireTools(t testing.TB) Tools {
	t.Helper()
	tl := Tools{Skil: os.Getenv("SKEVAL_SKIL_BIN"), Skrun: os.Getenv("SKEVAL_SKRUN_BIN")}
	if tl.Skil == "" || tl.Skrun == "" {
		t.Skip("SKEVAL_SKIL_BIN and SKEVAL_SKRUN_BIN not set: real runner tests need a built skil (feat/evidence-pipeline) and skrun")
	}
	return tl
}

// SkillFiles describes a skill package (name -> content). SKILL.md, skill.yaml, CHANGELOG.md, VERSION and checksums.txt are added.
type Package struct {
	Tgz           string
	PackageDigest string
	TreeDir       string
	TreeDigest    string
}

func BuildPackage(t testing.TB, tl Tools, name string, files map[string]string) *Package {
	t.Helper()
	root := t.TempDir()
	src := filepath.Join(root, "src")
	all := map[string]string{
		"SKILL.md":     "---\nname: " + name + "\ndescription: evaluation fixture\n---\n# " + name + "\nRun scripts/run.sh <task>.\n",
		"skill.yaml":   "contract_version: 1\nname: " + name + "\nversion: 1.0.0\ndescription: evaluation fixture\nowner: tests\nentrypoint: SKILL.md\nsecurity:\n  requires_network: false\n  requires_secrets: false\n  writes_files: false\n  runs_commands: false\n",
		"CHANGELOG.md": "# Changelog\n",
		"VERSION":      "1.0.0\n",
	}
	for k, v := range files {
		all[k] = v
	}
	var names []string
	for k := range all {
		names = append(names, k)
	}
	sort.Strings(names)
	var sums strings.Builder
	for _, k := range names {
		p := filepath.Join(src, filepath.FromSlash(k))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(all[k]), 0o644); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(all[k]))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), k)
	}
	if err := os.WriteFile(filepath.Join(src, "checksums.txt"), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	tgz := filepath.Join(root, name+".tgz")
	cmd := exec.Command(tl.Skil, "package", "build", src, "--output", tgz)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("skil package build: %v\n%s", err, out)
	}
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
	return &Package{Tgz: tgz, PackageDigest: pd, TreeDir: tree, TreeDigest: td}
}

// AuthOpts tweaks the minted authorization (for negative tests).
type AuthOpts struct {
	Mutate func(*evalauth.Payload)
	Key    ed25519.PrivateKey // default: the authorizer key
}

// ShellPin is the executable pin of this host's `sh` as skrun checks it: the base name and sha256 of the file the command resolves to (symlinks
// evaluated, e.g. "dash" on Debian/Ubuntu or "busybox" on Alpine). skrun's `exec --evaluation` refuses a command whose resolved file is not
// pinned by the authorization, so a placeholder pin ("sh" with a zero digest) makes every real sandbox case fail with "not pinned".
func ShellPin() evalauth.ExecutablePin {
	sh, err := exec.LookPath("sh")
	if err == nil {
		sh, err = filepath.EvalSymlinks(sh)
	}
	var b []byte
	if err == nil {
		b, err = os.ReadFile(sh)
	}
	if err != nil {
		panic("testkit: cannot resolve the host shell for the executable pin: " + err.Error())
	}
	h := sha256.Sum256(b)
	return evalauth.ExecutablePin{Name: filepath.Base(sh), SHA256: "sha256:" + hex.EncodeToString(h[:])}
}

func Caps() evalauth.Capabilities {
	return evalauth.Capabilities{Network: "none", Secrets: []string{}, WorkspaceWrite: true, Model: "scripted",
		Executables: []evalauth.ExecutablePin{ShellPin()},
		Limits:      evalauth.Limits{TimeoutSeconds: 30, MaxMemoryMB: 1024, MaxPIDs: 256, MaxOutputBytes: 1 << 20, MaxCPUSeconds: 30, MaxExecutions: 64}}
}

func MintAuth(t testing.TB, k *Keys, pkg *Package, s *spec.Spec, o AuthOpts) dsse.Envelope {
	t.Helper()
	sd, _ := s.Digest()
	su, _ := s.SuitesDigest()
	now := time.Now().UTC()
	p := evalauth.Payload{
		SchemaVersion: evalauth.SchemaVersion, AuthorizationID: evalauth.NewID(), Purpose: "evaluation", Environment: Environment,
		Audience: evalauth.AudienceRunner, ArtifactDigest: pkg.TreeDigest, PackageDigest: pkg.PackageDigest, SpecDigest: sd, SuiteDigest: su,
		RunnerKeyID: dsse.KeyID(pub(k.Runner)), TaskID: "task-1", RunID: "run-" + evalauth.NewID()[:8],
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(20 * time.Minute).Format(time.RFC3339),
		Capabilities: Caps(), IssuedBy: "skgate-assurance",
	}
	if o.Mutate != nil {
		o.Mutate(&p)
	}
	key := o.Key
	if key == nil {
		key = k.Authorizer
	}
	env, err := evalauth.Sign(key, p)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// MintTwin returns the Evaluation Authorization of audience skrun-evaluation that belongs to auth (the one of audience skeval-runner): same task, run, artifact,
// spec, suite, runner, capabilities and issuer key, another authorization id.
func MintTwin(t testing.TB, k *Keys, auth dsse.Envelope) dsse.Envelope {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(auth.Payload)
	if err != nil {
		return dsse.Envelope{}
	}
	var p evalauth.Payload
	if err := canon.StrictDecode(raw, &p); err != nil {
		return dsse.Envelope{}
	}
	p.AuthorizationID, p.Audience = evalauth.NewID(), evalauth.AudienceSkrun
	env, err := evalauth.Sign(k.Authorizer, p)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// Run executes spec against pkg with a real skrun sandbox (native `exec --evaluation`) and returns the record and the signed envelope.
func Run(t testing.TB, tl Tools, k *Keys, pkg *Package, s *spec.Spec, auth dsse.Envelope, mutate func(*runner.Config)) (*record.Record, *dsse.Envelope, error) {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "authorizer.pub")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(pub(k.Authorizer))), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &runner.Config{
		Spec: s, ArtifactDir: pkg.TreeDir, PackageDigest: pkg.PackageDigest, Authorization: auth, SkrunAuthorization: MintTwin(t, k, auth), Trust: k.Roots(t), Environment: Environment,
		ReplayDir: t.TempDir(), RunnerKey: k.Runner, WorkRoot: t.TempDir(), CanaryRoot: t.TempDir(),
	}
	cfg.Sandbox = &sandbox.Skrun{Bin: tl.Skrun, Environment: Environment, ReceiptKey: k.Receipt, ControlDir: t.TempDir(), ReplayDir: t.TempDir(),
		AuthorizerKeyFile: keyFile, RunnerKeyID: dsse.KeyID(pub(k.Runner))}
	if mutate != nil {
		mutate(cfg)
	}
	return runner.Run(context.Background(), cfg)
}

// Canonical re-signs a modified record (used to forge: the verifier must still catch inconsistencies a key holder could introduce).
func ReSign(t testing.TB, key ed25519.PrivateKey, r *record.Record) dsse.Envelope {
	t.Helper()
	env, err := record.Sign(key, r)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func Digest(v any) string { d, _ := canon.DigestOf(v); return d }

// WriteFakeSkrun writes a program that behaves like a skrun that cannot start a sandbox: it exits 0 and writes no receipt.
func WriteFakeSkrun(t testing.TB) string {
	p := filepath.Join(t.TempDir(), "skrun")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}
