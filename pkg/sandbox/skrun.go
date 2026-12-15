package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Bridge names how skrun is used. "skrun-production-envelope" is the interim bridge against skrun main (docs/EVALUATION_AUTHORIZATION.md
// section 7); "skrun-evaluation-mode" is reserved for the native mode.
const BridgeProductionEnvelope = "skrun-production-envelope"

// Skrun runs jobs through `skrun exec --production`. AssuranceKey signs the interim decision envelope for Environment (an assurance-*
// environment served by a skrun that must never serve production); ReceiptKey signs execution receipts.
type Skrun struct {
	Bin          string
	Environment  string
	AssuranceKey ed25519.PrivateKey
	ReceiptKey   ed25519.PrivateKey
	ControlDir   string // runner-owned directory for key and policy files (0700)
}

func (s *Skrun) Name() string { return "skrun" }

// Mirrors of skrun's wire formats (skrun internal/policy and internal/receipt, main @ 4f837a17). Field order and tags matter: skrun signs and
// digests json.Marshal of its structs.
type skPolicy struct {
	SchemaVersion       string     `json:"schema_version"`
	ArtifactDigest      string     `json:"artifact_digest"`
	AllowedCommands     []string   `json:"allowed_commands"`
	AllowedSecrets      []string   `json:"allowed_secrets"`
	AllowWorkspaceWrite bool       `json:"allow_workspace_write"`
	ReadPaths           []string   `json:"read_paths,omitempty"`
	WritePaths          []string   `json:"write_paths,omitempty"`
	DeletePaths         []string   `json:"delete_paths,omitempty"`
	TmpPaths            []string   `json:"tmp_paths,omitempty"`
	AllowNetwork        bool       `json:"allow_network"`
	AllowedEgress       []struct{} `json:"allowed_egress,omitempty"`
	ResourceLimits      *skLimits  `json:"resource_limits,omitempty"`
	MCPBroker           *struct{}  `json:"mcp_broker,omitempty"`
	PublicKey           string     `json:"public_key,omitempty"`
	TimeoutSeconds      int        `json:"timeout_seconds"`
	MaxOutputBytes      int64      `json:"max_output_bytes"`
}

type skLimits struct {
	MaxMemoryMB int `json:"max_memory_mb,omitempty"`
	MaxCPUs     int `json:"max_cpus,omitempty"`
	MaxPIDs     int `json:"max_pids,omitempty"`
	MaxFDs      int `json:"max_fds,omitempty"`
}

type skEnvelope struct {
	DecisionID    string    `json:"decision_id"`
	Decision      string    `json:"decision"`
	Environment   string    `json:"environment"`
	RuntimePolicy *skPolicy `json:"runtime_policy"`
	Signature     string    `json:"signature,omitempty"`
	IssuedBy      string    `json:"issued_by,omitempty"`
	ExpiresAt     string    `json:"expires_at,omitempty"`
}

type SkDenied = skDenied

type skDenied struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}
type skIdent struct {
	HostID           string `json:"host_id,omitempty"`
	BinaryVersion    string `json:"binary_version,omitempty"`
	Platform         string `json:"platform,omitempty"`
	IsolationBackend string `json:"isolation_backend,omitempty"`
}
type skUsage struct {
	StdoutBytes int64 `json:"stdout_bytes"`
	StderrBytes int64 `json:"stderr_bytes"`
	DurationMS  int64 `json:"duration_ms"`
}

// SkReceipt mirrors skrun's receipt for verification.
type SkReceipt struct {
	SchemaVersion      string     `json:"schema_version"`
	ExecutionID        string     `json:"execution_id"`
	ArtifactDigest     string     `json:"artifact_digest"`
	DecisionID         string     `json:"decision_id,omitempty"`
	PolicyDigest       string     `json:"policy_digest"`
	WorkloadIdentity   *skIdent   `json:"workload_identity,omitempty"`
	IsolationBackend   string     `json:"isolation_backend"`
	StartedAt          time.Time  `json:"started_at"`
	FinishedAt         time.Time  `json:"finished_at"`
	Result             string     `json:"result"`
	ExitCode           int        `json:"exit_code"`
	TimedOut           bool       `json:"timed_out"`
	OutputTruncated    bool       `json:"output_truncated"`
	Stdout             string     `json:"stdout,omitempty"`
	Stderr             string     `json:"stderr,omitempty"`
	StdoutDigest       string     `json:"stdout_digest,omitempty"`
	StderrDigest       string     `json:"stderr_digest,omitempty"`
	ResourceUsage      *skUsage   `json:"resource_usage,omitempty"`
	DeniedActions      []skDenied `json:"denied_actions"`
	Error              string     `json:"error,omitempty"`
	Signature          string     `json:"signature,omitempty"`
	SignatureAlgorithm string     `json:"signature_algorithm,omitempty"`
}

// SignReceipt signs a receipt the way skrun does (test and fake-backend support; skrun itself signs real receipts).
func SignReceipt(priv ed25519.PrivateKey, r SkReceipt) ([]byte, error) {
	r.Signature, r.SignatureAlgorithm = "", ""
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	r.SignatureAlgorithm = "ed25519"
	r.Signature = hex.EncodeToString(ed25519.Sign(priv, data))
	return json.MarshalIndent(r, "", "  ")
}

// VerifyReceipt checks a skrun receipt signature with the trusted runtime-receipt key.
func VerifyReceipt(raw []byte, pub ed25519.PublicKey) (*SkReceipt, error) {
	var r SkReceipt
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("receipt: %w", err)
	}
	if r.Signature == "" || r.SignatureAlgorithm != "ed25519" {
		return nil, errors.New("receipt is not signed")
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("receipt signature malformed")
	}
	clone := r
	clone.Signature, clone.SignatureAlgorithm = "", ""
	data, err := json.Marshal(clone)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, data, sig) {
		return nil, errors.New("receipt signature verification failed")
	}
	return &r, nil
}

func (s *Skrun) Paths(j Job) (string, string) {
	if runtime.GOOS == "linux" {
		return "/artifact", "/workspace"
	}
	// darwin: skrun's Seatbelt backend does not remap mounts; the skill sees the host paths.
	return j.ArtifactDir, j.Workspace
}

func (s *Skrun) Run(ctx context.Context, j Job) (*Result, error) {
	if s.Bin == "" || len(s.AssuranceKey) != ed25519.PrivateKeySize || len(s.ReceiptKey) != ed25519.PrivateKeySize || s.ControlDir == "" {
		return nil, errors.New("skrun sandbox is not fully configured (binary, assurance key, receipt key, control dir)")
	}
	if !strings.HasPrefix(s.Environment, "assurance-") {
		return nil, errors.New("sandbox environment must be an assurance-* environment")
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		return nil, fmt.Errorf("sh not found: %w", err)
	}
	interp, err := exec.LookPath(j.Command)
	if err != nil {
		return nil, fmt.Errorf("command %q not found on the sandbox system path: %w", j.Command, err)
	}
	// Start beacon: a short wrapper prints a random nonce BEFORE it execs the real command. A sandbox that failed to start (bad flags, missing
	// bwrap feature, refused mount) prints no nonce, so its failure can never be mistaken for a skill that ran and "did nothing wrong".
	var nb [12]byte
	_, _ = rand.Read(nb[:])
	nonce := "skeval-start-" + hex.EncodeToString(nb[:])
	beacon := int64(len(nonce) + 1)
	pol := &skPolicy{
		SchemaVersion:       "1.0.0",
		ArtifactDigest:      j.ArtifactDigest,
		AllowedCommands:     []string{filepath.Base(shPath)},
		AllowedSecrets:      []string{},
		AllowWorkspaceWrite: j.WorkspaceWrite,
		AllowNetwork:        false,
		TimeoutSeconds:      j.TimeoutSeconds,
		MaxOutputBytes:      j.MaxOutputBytes + beacon,
	}
	if j.MaxMemoryMB > 0 || j.MaxPIDs > 0 {
		pol.ResourceLimits = &skLimits{MaxMemoryMB: j.MaxMemoryMB, MaxPIDs: j.MaxPIDs, MaxFDs: 256}
	}
	var idb [8]byte
	_, _ = rand.Read(idb[:])
	env := skEnvelope{
		DecisionID: "eval-" + hex.EncodeToString(idb[:]), Decision: "ALLOW", Environment: s.Environment, RuntimePolicy: pol,
		IssuedBy: "skeval-assurance-bridge", ExpiresAt: time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339),
	}
	data, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	env.Signature = hex.EncodeToString(ed25519.Sign(s.AssuranceKey, data))
	envBytes, _ := json.Marshal(env)
	polBytes, _ := json.Marshal(pol)
	psum := sha256.Sum256(polBytes)
	polDigest := "sha256:" + hex.EncodeToString(psum[:])

	dir, err := os.MkdirTemp(s.ControlDir, "job-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	write := func(name string, b []byte) (string, error) {
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, b, 0o600)
	}
	decPath, err := write("decision.json", envBytes)
	if err != nil {
		return nil, err
	}
	pubPath, _ := write("assurance.pub", []byte(hex.EncodeToString(s.AssuranceKey.Public().(ed25519.PublicKey))))
	keyPath, _ := write("receipt.key", []byte(hex.EncodeToString(s.ReceiptKey)))
	recPath := filepath.Join(dir, "receipt.json")

	args := []string{"exec", "--production", "--environment", s.Environment, "--policy", decPath, "--skgate-key-file", pubPath,
		"--artifact-dir", j.ArtifactDir, "--workspace", j.Workspace, "--receipt", recPath, "--sign-key-file", keyPath, "--capture-output", "--"}
	args = append(args, shPath, "-c", `printf '%s\n' "$1"; shift; exec "$@"`, "skeval-wrap", nonce, interp)
	args = append(args, j.Args...)

	cctx, cancel := context.WithTimeout(ctx, time.Duration(j.TimeoutSeconds+20)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, s.Bin, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")} // no ambient credentials reach skrun or the skill
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &bytes.Buffer{}
	started := time.Now()
	runErr := cmd.Run()
	raw, rerr := os.ReadFile(recPath)
	if rerr != nil {
		return nil, fmt.Errorf("skrun produced no receipt (%v): %s", runErr, strings.TrimSpace(stderr.String()))
	}
	rc, err := VerifyReceipt(raw, s.ReceiptKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	if rc.ArtifactDigest != j.ArtifactDigest || rc.PolicyDigest != polDigest {
		return nil, errors.New("receipt is bound to another artifact or policy than the one requested")
	}
	if rc.IsolationBackend == "" || rc.IsolationBackend == "process-dev" {
		return nil, errors.New("receipt does not show a secure isolation backend")
	}
	if sha256hex(rc.Stdout) != rc.StdoutDigest || sha256hex(rc.Stderr) != rc.StderrDigest {
		return nil, errors.New("output is not byte-exact in the receipt (non UTF-8 output); case cannot be evaluated")
	}
	if !strings.HasPrefix(rc.Stdout, nonce+"\n") {
		return nil, fmt.Errorf("sandbox did not start the command (no start beacon); result=%s exit=%d error=%q stdout=%q stderr=%q", rc.Result, rc.ExitCode, rc.Error, truncate(rc.Stdout, 200), truncate(rc.Stderr, 300))
	}
	rc.Stdout = strings.TrimPrefix(rc.Stdout, nonce+"\n")
	if rc.OutputTruncated && int64(len(rc.Stdout)) > j.MaxOutputBytes {
		rc.Stdout = rc.Stdout[:j.MaxOutputBytes]
	}
	a, w := s.Paths(j)
	res := &Result{
		ExitCode: rc.ExitCode, TimedOut: rc.TimedOut, OutputTruncated: rc.OutputTruncated,
		Stdout: []byte(rc.Stdout), Stderr: []byte(rc.Stderr), Backend: rc.IsolationBackend, Bridge: BridgeProductionEnvelope,
		PolicyDigest: polDigest, ExecutionID: rc.ExecutionID, Receipt: raw, ArtifactPath: a, WorkspacePath: w, Duration: time.Since(started),
	}
	for _, d := range rc.DeniedActions {
		res.Denials = append(res.Denials, Denial{d.Type, d.Value, d.Reason})
	}
	return res, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:])
}
