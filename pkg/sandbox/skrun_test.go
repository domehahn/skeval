package sandbox_test

import (
	"context"
	"crypto/sha256"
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
	"github.com/domehahn/skeval/pkg/sandbox"
)

// These tests drive the real Skrun adapter against a scripted stand-in for the skrun binary that writes a prepared receipt. They prove what the
// adapter REFUSES; that a real skrun runs real commands is covered by ./e2e.

const tree = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func sum(s string) string { h := sha256.Sum256([]byte(s)); return "sha256:" + hex.EncodeToString(h[:]) }

type env struct {
	k    *testkit.Keys
	gate *testkit.Gate
	job  sandbox.Job
}

func newEnv(t *testing.T) *env {
	k := testkit.NewKeys()
	return &env{k: k, gate: testkit.NewGate(t, k.Assurance, testkit.Environment),
		job: sandbox.Job{ArtifactDir: t.TempDir(), ArtifactDigest: tree, Workspace: t.TempDir(), Command: "sh", Args: []string{"x"}, TimeoutSeconds: 5, MaxOutputBytes: 100}}
}

// policyDigest recomputes what the adapter will authorize for e.job.
func (e *env) policyDigest(t *testing.T) string {
	sh, _ := os.Executable()
	_ = sh
	doc, err := e.gate.Issue(context.Background(), sandbox.IssueRequest{RunID: "r", ArtifactDigest: tree, Command: shPath(), TimeoutSeconds: 5, MaxOutputBytes: 100 + 38})
	if err != nil {
		t.Fatal(err)
	}
	var outer struct {
		S struct{ Payload string } `json:"signed_authorization"`
	}
	_ = json.Unmarshal(doc, &outer)
	raw, _ := base64.StdEncoding.DecodeString(outer.S.Payload)
	var p struct {
		Policy sandbox.SkPolicy `json:"runtime_policy"`
	}
	_ = json.Unmarshal(raw, &p)
	b, _ := json.Marshal(p.Policy)
	return sum(string(b))
}

func shPath() string {
	p, _ := filepath.EvalSymlinks("/bin/sh")
	return p
}

// run writes a prepared receipt (made by mutate) via a stand-in "skrun" script and runs the adapter.
func (e *env) run(t *testing.T, mutate func(*sandbox.SkReceipt), signer func() []byte) error {
	rc := sandbox.SkReceipt{SchemaVersion: "1.0.0", ExecutionID: "e1", ArtifactDigest: tree, PolicyDigest: e.policyDigest(t), IsolationBackend: "linux-bubblewrap",
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Result: "SUCCESS", DeniedActions: []sandbox.SkDenied{}}
	mutate(&rc)
	rc.StdoutDigest, rc.StderrDigest = sum(rc.Stdout), sum(rc.Stderr)
	key := e.k.Receipt
	if signer != nil {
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
	s := &sandbox.Skrun{Bin: script, Environment: testkit.Environment, Issuer: e.gate, GateURL: e.gate.URL(), GateToken: e.gate.Token,
		KeySetFile: e.gate.KeySetFile(t), ReceiptKey: e.k.Receipt, ControlDir: t.TempDir()}
	_, err = s.Run(context.Background(), e.job)
	return err
}

func TestAdapterRefusesUntrustworthyReceipts(t *testing.T) {
	cases := map[string]struct {
		mutate func(*sandbox.SkReceipt)
		other  bool
		want   string
	}{
		"no start beacon (sandbox did not start)": {mutate: func(r *sandbox.SkReceipt) { r.Stdout = "hello\n"; r.Stderr = "bwrap: Unknown option --rlimit-as" }, want: "no start beacon"},
		"other artifact":        {mutate: func(r *sandbox.SkReceipt) { r.ArtifactDigest = sum("x") }, want: "another artifact or policy"},
		"other policy":          {mutate: func(r *sandbox.SkReceipt) { r.PolicyDigest = sum("x") }, want: "another artifact or policy"},
		"insecure backend":      {mutate: func(r *sandbox.SkReceipt) { r.IsolationBackend = "process-dev" }, want: "secure isolation"},
		"empty backend":         {mutate: func(r *sandbox.SkReceipt) { r.IsolationBackend = "" }, want: "secure isolation"},
		"signed by another key": {mutate: func(r *sandbox.SkReceipt) {}, other: true, want: "signature"},
		"beacon of another run": {mutate: func(r *sandbox.SkReceipt) { r.Stdout = "skeval-start-deadbeef\nresult\n" }, want: "no start beacon"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			var signer func() []byte
			if c.other {
				signer = func() []byte { return nil }
			}
			err := e.run(t, c.mutate, signer)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestAdapterRefusesToRunWithoutAnAssuranceEnvironmentOrGate(t *testing.T) {
	e := newEnv(t)
	s := &sandbox.Skrun{Bin: "skrun", Environment: "production", Issuer: e.gate, GateURL: e.gate.URL(), GateToken: "t", KeySetFile: "k", ReceiptKey: e.k.Receipt, ControlDir: t.TempDir()}
	if _, err := s.Run(context.Background(), e.job); err == nil || !strings.Contains(err.Error(), "assurance") {
		t.Fatalf("production environment must be refused: %v", err)
	}
	s = &sandbox.Skrun{Bin: "skrun", Environment: testkit.Environment, ControlDir: t.TempDir()}
	if _, err := s.Run(context.Background(), e.job); err == nil || !strings.Contains(err.Error(), "not fully configured") {
		t.Fatalf("missing issuer/gate must be refused: %v", err)
	}
}
