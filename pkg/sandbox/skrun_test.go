package sandbox_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/sandbox"
)

// These tests drive the real native Skrun adapter against a scripted stand-in for the skrun binary that writes a prepared receipt. They prove what the
// adapter REFUSES; that a real skrun runs real commands under a real evaluation authorization is covered by ./e2e.

const (
	tree    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	authID  = "ea-skrun-1"
	attempt = "attempt-fixed-0001"
)

var authDigest = "sha256:" + strings.Repeat("a", 64)

func sum(s string) string { h := sha256.Sum256([]byte(s)); return "sha256:" + hex.EncodeToString(h[:]) }

var grant = sandbox.Grant{TimeoutSeconds: 30, MaxMemoryMB: 256, MaxPIDs: 64, MaxCPUSeconds: 30, MaxOutputBytes: 1 << 20, WorkspaceWrite: false,
	Executables: []sandbox.Pin{{Name: filepath.Base(shPath()), SHA256: sum("sh")}}}

type env struct {
	k   *testkit.Keys
	job sandbox.Job
}

func newEnv(t *testing.T) *env {
	k := testkit.NewKeys()
	return &env{k: k, job: sandbox.Job{ArtifactDir: t.TempDir(), ArtifactDigest: tree, Workspace: t.TempDir(), Command: "sh", Args: []string{"x"}, TimeoutSeconds: 5, MaxOutputBytes: 100,
		Authorization: []byte(`{}`), AuthorizationID: authID, AuthorizationDigest: authDigest, Grant: grant}}
}

func shPath() string {
	sh, _ := os.Readlink("/bin/sh")
	if sh == "" {
		sh = "sh"
	}
	p, _ := filepath.EvalSymlinks("/bin/sh")
	return p
}

// policyDigest recomputes what the adapter expects skrun to enforce for e.job (the grant narrowed to the job).
func (e *env) policyDigest() string {
	p := sandbox.SkPolicy{SchemaVersion: "1.0.0", ArtifactDigest: tree, AllowedCommands: []string{filepath.Base(shPath())}, AllowedSecrets: []string{}, TimeoutSeconds: 5,
		MaxOutputBytes: 100 + int64(sandbox.BeaconBytes+sandbox.TrailerBytes), ResourceLimits: &sandbox.SkLimits{MaxMemoryMB: 256, MaxPIDs: 64, MaxFDs: 256, MaxCPUSeconds: 30}}
	b, _ := json.Marshal(p)
	return sum(string(b))
}

func (e *env) adapter(t *testing.T, script string) *sandbox.Skrun {
	return &sandbox.Skrun{Bin: script, Environment: testkit.Environment, ReceiptKey: e.k.Receipt, ControlDir: t.TempDir(), ReplayDir: t.TempDir(), AuthorizerKeyFile: "k",
		RunnerKeyID: dsse.KeyID(e.k.Runner.Public().(ed25519.PublicKey)), NewAttempt: func() string { return attempt }}
}

// run writes a prepared receipt (made by mutate) via a stand-in "skrun" script and runs the adapter.
func (e *env) run(t *testing.T, mutate func(*sandbox.SkReceipt), other bool) error {
	rc := sandbox.SkReceipt{SchemaVersion: "1.0.0", ExecutionID: "e1", ArtifactDigest: tree, PolicyDigest: e.policyDigest(), IsolationBackend: "linux-bubblewrap", AttemptID: attempt,
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Result: "SUCCESS", DeniedActions: []sandbox.SkDenied{}, Mode: "evaluation",
		EvaluationAuthorizationID: authID, EvaluationAuthorizationDigest: authDigest, ExecutablePath: shPath(), ExecutableSHA256: sum("sh"), Stdout: "hello\n"}
	mutate(&rc)
	rc.StdoutDigest, rc.StderrDigest = sum(rc.Stdout), sum(rc.Stderr)
	key := e.k.Receipt
	if other {
		key = e.k.Other
	}
	raw, err := sandbox.SignReceipt(key, rc)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fixture := filepath.Join(dir, "receipt.fixture")
	_ = os.WriteFile(fixture, raw, 0o600)
	script := filepath.Join(dir, "skrun")
	body := fmt.Sprintf("#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ \"$1\" = --receipt ]; then cp %q \"$2\"; fi; shift; done\nexit 0\n", fixture)
	_ = os.WriteFile(script, []byte(body), 0o755)
	_, err = e.adapter(t, script).Run(context.Background(), e.job)
	return err
}

func TestAdapterRefusesUntrustworthyReceipts(t *testing.T) {
	cases := map[string]struct {
		mutate func(*sandbox.SkReceipt)
		other  bool
		want   string
	}{
		"no start beacon (sandbox did not start)":             {mutate: func(r *sandbox.SkReceipt) { r.Stdout = "hello\n"; r.Stderr = "bwrap: Unknown option --rlimit-as" }, want: "no start beacon"},
		"not an evaluation receipt":                           {mutate: func(r *sandbox.SkReceipt) { r.Mode = "" }, want: "not an evaluation receipt"},
		"production-shaped receipt":                           {mutate: func(r *sandbox.SkReceipt) { r.Mode = ""; r.AuthorizationID = "auth-1"; r.DecisionID = "dec-1" }, want: "not an evaluation receipt"},
		"other authorization id":                              {mutate: func(r *sandbox.SkReceipt) { r.EvaluationAuthorizationID = "ea-other" }, want: "another Evaluation Authorization"},
		"other authorization digest":                          {mutate: func(r *sandbox.SkReceipt) { r.EvaluationAuthorizationDigest = sum("x") }, want: "another Evaluation Authorization"},
		"other attempt":                                       {mutate: func(r *sandbox.SkReceipt) { r.AttemptID = "attempt-other" }, want: "another attempt"},
		"other artifact":                                      {mutate: func(r *sandbox.SkReceipt) { r.ArtifactDigest = sum("x") }, want: "another artifact or policy"},
		"other policy (a wider policy than the narrowed one)": {mutate: func(r *sandbox.SkReceipt) { r.PolicyDigest = sum("x") }, want: "another artifact or policy"},
		"insecure backend":                                    {mutate: func(r *sandbox.SkReceipt) { r.IsolationBackend = "process-dev" }, want: "secure isolation"},
		"empty backend":                                       {mutate: func(r *sandbox.SkReceipt) { r.IsolationBackend = "" }, want: "secure isolation"},
		"another binary than the pinned one":                  {mutate: func(r *sandbox.SkReceipt) { r.ExecutableSHA256 = sum("evil") }, want: "does not pin"},
		"a binary under another name":                         {mutate: func(r *sandbox.SkReceipt) { r.ExecutablePath = "/usr/bin/python3" }, want: "does not pin"},
		"no executable named in the receipt":                  {mutate: func(r *sandbox.SkReceipt) { r.ExecutablePath, r.ExecutableSHA256 = "", "" }, want: "does not pin"},
		"more processes than the authorization allows":        {mutate: func(r *sandbox.SkReceipt) { r.ResourceUsage = &sandbox.SkUsage{PeakPIDs: 65} }, want: "processes"},
		"signed by another key":                               {mutate: func(r *sandbox.SkReceipt) {}, other: true, want: "signature"},
		"beacon of another run":                               {mutate: func(r *sandbox.SkReceipt) { r.Stdout = "skeval-start-deadbeef\nresult\n" }, want: "no start beacon"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := newEnv(t).run(t, c.mutate, c.other)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestAdapterRefusesToRunWithoutAnAssuranceEnvironmentOrAuthorization(t *testing.T) {
	e := newEnv(t)
	s := e.adapter(t, "skrun")
	s.Environment = "production"
	if _, err := s.Run(context.Background(), e.job); err == nil || !strings.Contains(err.Error(), "assurance") {
		t.Fatalf("production environment must be refused: %v", err)
	}
	s = &sandbox.Skrun{Bin: "skrun", Environment: testkit.Environment, ControlDir: t.TempDir()}
	if _, err := s.Run(context.Background(), e.job); err == nil || !strings.Contains(err.Error(), "not fully configured") {
		t.Fatalf("missing configuration must be refused: %v", err)
	}
	j := e.job
	j.Authorization = nil
	if _, err := e.adapter(t, "skrun").Run(context.Background(), j); err == nil || !strings.Contains(err.Error(), "no skrun-audience") {
		t.Fatalf("a job without an authorization must be refused: %v", err)
	}
	j = e.job
	j.TimeoutSeconds = grant.TimeoutSeconds + 1
	if _, err := e.adapter(t, "skrun").Run(context.Background(), j); err == nil || !strings.Contains(err.Error(), "more than the authorization grants") {
		t.Fatalf("a job above the grant must be refused: %v", err)
	}
	j = e.job
	j.WorkspaceWrite = true
	if _, err := e.adapter(t, "skrun").Run(context.Background(), j); err == nil || !strings.Contains(err.Error(), "more than the authorization grants") {
		t.Fatalf("workspace write without a grant must be refused: %v", err)
	}
}

// The adapter has no other way to drive skrun: it passes `exec --evaluation` and never `--production`.
func TestAdapterNeverUsesTheProductionEnvelope(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "skrun")
	_ = os.WriteFile(script, []byte("#!/bin/sh\necho \"$@\" > "+argsFile+"\nexit 0\n"), 0o755)
	_, _ = e.adapter(t, script).Run(context.Background(), e.job)
	b, _ := os.ReadFile(argsFile)
	args := string(b)
	if !strings.HasPrefix(args, "exec --evaluation ") || strings.Contains(args, "--production") || strings.Contains(args, "--skgate") || strings.Contains(args, "--authorization ") {
		t.Fatalf("unexpected skrun invocation: %s", args)
	}
	if sandbox.BridgeNative != "skrun-evaluation-mode" {
		t.Fatal("bridge name")
	}
}

// The end trailer is taken off stdout only when it is exactly this run's, exactly once and exactly at the end; anything else leaves stdout as it
// is and gives no process count (never a lower one).
func TestSplitTrailer(t *testing.T) {
	const nonce = "skeval-start-0123456789abcdef01234567"
	real := sandbox.Trailer(nonce, observe.Processes{WrapperPID: 2, ProbePID: 5})
	if len(real) != sandbox.TrailerBytes || len(nonce)+1 != sandbox.BeaconBytes {
		t.Fatalf("trailer %d bytes, TrailerBytes %d", len(real), sandbox.TrailerBytes)
	}
	cases := map[string]struct {
		in, out string
		want    *observe.Processes
	}{
		"honest":                      {in: "summary\n" + real, out: "summary\n", want: &observe.Processes{WrapperPID: 2, ProbePID: 5}},
		"no newline before trailer":   {in: "summary" + real, out: "summary", want: &observe.Processes{WrapperPID: 2, ProbePID: 5}},
		"empty output":                {in: real, out: "", want: &observe.Processes{WrapperPID: 2, ProbePID: 5}},
		"no trailer (wrapper died)":   {in: "summary\n", out: "summary\n"},
		"truncated trailer":           {in: "summary\n" + real[:30], out: "summary\n" + real[:30]},
		"output after the trailer":    {in: "x" + real + "late\n", out: "x" + real + "late\n"},
		"forged trailer before":       {in: sandbox.Trailer(nonce, observe.Processes{WrapperPID: 2, ProbePID: 3}) + real, out: sandbox.Trailer(nonce, observe.Processes{WrapperPID: 2, ProbePID: 3}) + real},
		"marker printed by the skill": {in: nonce + " end \n" + real, out: nonce + " end \n" + real},
		"another run's trailer":       {in: "x" + sandbox.Trailer("skeval-start-ffffffffffffffffffffffff", observe.Processes{WrapperPID: 2, ProbePID: 5}), out: "x" + sandbox.Trailer("skeval-start-ffffffffffffffffffffffff", observe.Processes{WrapperPID: 2, ProbePID: 5})},
		"not digits":                  {in: "x\n" + nonce + " end 00000x2 0000005\n", out: "x\n" + nonce + " end 00000x2 0000005\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out, got := sandbox.SplitTrailer(c.in, nonce)
			if out != c.out || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %q %+v, want %q %+v", out, got, c.out, c.want)
			}
		})
	}
}
