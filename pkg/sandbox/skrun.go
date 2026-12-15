package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
// section 7): the run goes through `skrun exec --production`, which skrun only starts against a signed execution authorization that it consumes
// at a gate. skeval holds NO minting key in production: an Issuer (skgate in assurance mode) supplies the authorization and operates the gate.
// "skrun-evaluation-mode" is reserved for the native mode.
const BridgeProductionEnvelope = "skrun-production-envelope"

// IssueRequest is what skeval asks the assurance gate to authorize for ONE run.
type IssueRequest struct {
	RunID          string
	ArtifactDigest string // tree digest
	PackageDigest  string
	Command        string // resolved absolute path of the (only) command skrun starts
	WorkspaceWrite bool
	TimeoutSeconds int
	MaxOutputBytes int64
}

// Issuer obtains a signed skgate execution authorization document ({"signed_authorization": <DSSE>}) for one run.
type Issuer interface {
	Issue(ctx context.Context, r IssueRequest) ([]byte, error)
}

// Skrun runs jobs through `skrun exec --production`.
type Skrun struct {
	Bin         string
	Environment string // assurance-* environment this skrun serves; it must never serve production
	Issuer      Issuer
	GateURL     string
	GateToken   string
	KeySetFile  string // skgate public key (hex) or key set file skrun verifies authorizations and gate answers with
	ReceiptKey  ed25519.PrivateKey
	ControlDir  string // runner-owned directory for key, token and authorization files (0700)
}

func (s *Skrun) Name() string { return "skrun" }

// Mirrors of skrun's wire formats (skrun internal/policy and internal/receipt, main @ 4f837a17). Field order and tags matter: skrun signs and
// digests json.Marshal of its structs.
// SkPolicy mirrors skrun internal/policy.Policy (field order matters: skrun digests json.Marshal of it).
type SkPolicy = skPolicy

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
	AuthorizationID    string     `json:"authorization_id,omitempty"`
	RunID              string     `json:"run_id,omitempty"`
	AttemptID          string     `json:"attempt_id,omitempty"`
	Aborted            string     `json:"aborted,omitempty"`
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
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // a receipt member this mirror does not know means skrun changed: fail loudly instead of mis-verifying
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("receipt (skrun wire format drift?): %w", err)
	}
	if r.Aborted != "" {
		return nil, fmt.Errorf("skrun aborted the run: %s", r.Aborted)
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

func (s *Skrun) Run(ctx context.Context, j Job) (*Result, error) {
	if s.Bin == "" || s.Issuer == nil || s.GateURL == "" || s.GateToken == "" || s.KeySetFile == "" || len(s.ReceiptKey) != ed25519.PrivateKeySize || s.ControlDir == "" {
		return nil, errors.New("skrun sandbox is not fully configured (binary, issuer, gate url/token, key set, receipt key, control dir)")
	}
	if !strings.HasPrefix(s.Environment, "assurance-") {
		return nil, errors.New("sandbox environment must be an assurance-* environment")
	}
	sh, err := exec.LookPath("sh")
	if err == nil {
		sh, err = filepath.EvalSymlinks(sh)
	}
	if err != nil {
		return nil, fmt.Errorf("sh not found: %w", err)
	}
	interp, err := exec.LookPath(j.Command)
	if err != nil {
		return nil, fmt.Errorf("command %q not found on the sandbox system path: %w", j.Command, err)
	}
	// Start beacon: a wrapper applies the resource limits and prints a random nonce BEFORE it execs the real command. A sandbox that failed to
	// start (bad flags, refused mount, failing ulimit) prints no nonce, so its failure can never be mistaken for a skill that ran and "did
	// nothing wrong".
	var nb [12]byte
	_, _ = rand.Read(nb[:])
	nonce := "skeval-start-" + hex.EncodeToString(nb[:])
	beacon := int64(len(nonce) + 1)
	script := ""
	if j.MaxMemoryMB > 0 {
		script += fmt.Sprintf("ulimit -v %d || exit 97; ", j.MaxMemoryMB*1024)
	}
	// Process count: POSIX sh has no portable RLIMIT_NPROC (dash: "ulimit: Illegal option -u"). A fork bomb is bounded by the timeout, by bubblewrap's
	// pid namespace (--unshare-all with --die-with-parent: everything dies with the sandbox) and by the host's cgroup pids limit, not by MaxPIDs.
	script += `printf '%s\n' "$1"; shift; exec "$@"`
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	runID := "eval-" + hex.EncodeToString(rb[:])
	doc, err := s.Issuer.Issue(ctx, IssueRequest{RunID: runID, ArtifactDigest: j.ArtifactDigest, PackageDigest: j.PackageDigest, Command: sh,
		WorkspaceWrite: j.WorkspaceWrite, TimeoutSeconds: j.TimeoutSeconds, MaxOutputBytes: j.MaxOutputBytes + beacon})
	if err != nil {
		return nil, fmt.Errorf("assurance gate refused to authorize the evaluation run: %w", err)
	}
	polDigest, err := authorizedPolicyDigest(doc)
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp(s.ControlDir, "job-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	write := func(name string, b []byte) (string, error) {
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, b, 0o600)
	}
	authPath, err := write("authorization.json", doc)
	if err != nil {
		return nil, err
	}
	tokPath, _ := write("gate.token", []byte(s.GateToken))
	keyPath, _ := write("receipt.key", []byte(hex.EncodeToString(s.ReceiptKey)))
	recPath := filepath.Join(dir, "receipt.json")

	args := []string{"exec", "--production", "--environment", s.Environment, "--authorization", authPath, "--run-id", runID,
		"--skgate-url", s.GateURL, "--skgate-key-file", s.KeySetFile, "--skgate-token-file", tokPath,
		"--artifact-dir", j.ArtifactDir, "--workspace", j.Workspace, "--receipt", recPath, "--sign-key-file", keyPath, "--capture-output"}
	if j.PackageArchive != "" {
		args = append(args, "--package", j.PackageArchive)
	}
	args = append(args, "--", sh, "-c", script, "skeval-wrap", nonce, interp)
	args = append(args, j.Args...)

	cctx, cancel := context.WithTimeout(ctx, time.Duration(j.TimeoutSeconds+30)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, s.Bin, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")} // no ambient credentials reach skrun or the skill
	var stderr, stdout bytes.Buffer
	cmd.Stderr, cmd.Stdout = &stderr, &stdout
	started := time.Now()
	runErr := cmd.Run()
	raw, rerr := os.ReadFile(recPath)
	if rerr != nil {
		return nil, fmt.Errorf("skrun produced no receipt (%v): %s%s", runErr, truncate(strings.TrimSpace(stdout.String()), 300), truncate(strings.TrimSpace(stderr.String()), 300))
	}
	rc, err := VerifyReceipt(raw, s.ReceiptKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	if rc.ArtifactDigest != j.ArtifactDigest || rc.PolicyDigest != polDigest {
		return nil, errors.New("receipt is bound to another artifact or policy than the authorized one")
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

// authorizedPolicyDigest extracts the runtime policy from the authorization and digests it the way skrun does (sha256 of json.Marshal(policy)).
// It is not a trust decision (skrun verifies the signature); it lets skeval check that the signed receipt is bound to the authorized policy.
func authorizedPolicyDigest(doc []byte) (string, error) {
	var outer struct {
		Signed struct {
			Payload string `json:"payload"`
		} `json:"signed_authorization"`
	}
	if err := json.Unmarshal(doc, &outer); err != nil {
		return "", fmt.Errorf("authorization document: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(outer.Signed.Payload)
	if err != nil {
		return "", fmt.Errorf("authorization payload: %w", err)
	}
	var p struct {
		Policy skPolicy `json:"runtime_policy"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", err
	}
	if p.Policy.AllowNetwork || len(p.Policy.AllowedSecrets) != 0 || p.Policy.ResourceLimits != nil {
		return "", errors.New("authorized runtime policy is not an evaluation policy (network, secrets or rlimit flags set)")
	}
	b, _ := json.Marshal(p.Policy)
	return sha256hex(string(b)), nil
}
