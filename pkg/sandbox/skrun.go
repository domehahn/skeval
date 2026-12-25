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

	"github.com/domehahn/skeval/pkg/observe"
)

// BeaconBytes is the length of the start beacon line ("skeval-start-" + 24 hex + "\n") the wrapper prints before the command. skrun enforces one
// max_output_bytes per stream, so the case limit is raised by BeaconBytes for skrun to fit the beacon into stdout; stderr, which carries no
// beacon, can therefore reach the case limit plus BeaconBytes under skrun's enforcement (the verifier allows exactly that, nothing more).
const BeaconBytes = len("skeval-start-") + 24 + 1

// TrailerBytes is the length of the end trailer ("\n" + nonce + " end " + wrapper pid + " " + probe pid, both as 7 digits, + "\n") the wrapper
// prints after the command has ended (see observe.Processes). skrun's per-stream limit is raised by it as well, so the case limit stays what the
// skill's own output may use.
const TrailerBytes = 1 + BeaconBytes - 1 + len(" end ") + 7 + 1 + 7 + 1

// trailerMarker is the text that starts the end trailer of the run whose start beacon is nonce.
func trailerMarker(nonce string) string { return nonce + " end " }

// SplitTrailer takes the wrapper's end trailer off stdout (the output after the start beacon nonce). The trailer is accepted only if its marker
// occurs exactly once and it is exactly the last bytes of stdout; otherwise stdout is returned unchanged and the process count is nil (not
// observed): a skill that prints a trailer of its own, writes after the wrapper's, or fills the output limit gets no count, never a lower one.
// The adapter and the verifier both use it.
func SplitTrailer(stdout, nonce string) (string, *observe.Processes) {
	m := trailerMarker(nonce)
	if nonce == "" || strings.Count(stdout, m) != 1 {
		return stdout, nil
	}
	i := strings.LastIndex(stdout, "\n"+m)
	if i < 0 {
		return stdout, nil
	}
	t := stdout[i+1+len(m):] // "WWWWWWW PPPPPPP\n"
	if len(t) != 16 || t[7] != ' ' || t[15] != '\n' {
		return stdout, nil
	}
	w, ok1 := digits(t[:7])
	p, ok2 := digits(t[8:15])
	if !ok1 || !ok2 {
		return stdout, nil
	}
	return stdout[:i], &observe.Processes{WrapperPID: w, ProbePID: p}
}

func digits(s string) (int, bool) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// Trailer renders the end trailer the wrapper prints (tests and the fake sandbox use it to produce the real format).
func Trailer(nonce string, p observe.Processes) string {
	return fmt.Sprintf("\n%s%07d %07d\n", trailerMarker(nonce), p.WrapperPID, p.ProbePID)
}

// BridgeNative is the only way skeval drives skrun: `skrun exec --evaluation` (docs/EVALUATION_AUTHORIZATION.md section 7). There is no other bridge:
// skeval never starts anything through `skrun exec --production`, never asks a gate for an ALLOW-shaped authorization and holds no minting key.
const BridgeNative = "skrun-evaluation-mode"

// Skrun runs jobs through `skrun exec --evaluation`.
type Skrun struct {
	Bin         string
	Environment string // assurance-* environment this skrun serves; it must never serve production
	ReceiptKey  ed25519.PrivateKey
	ControlDir  string // runner-owned directory for key and authorization files (0700)
	// ReplayDir is skrun's own single-use ledger (--evaluation-replay-dir). It is separate from the runner's ledger: the same authorization id is
	// spent once by the runner (audience skeval-runner) and once per case by skrun (audience skrun-evaluation).
	ReplayDir string
	// AuthorizerKeyFile holds the evaluation-authorizer public key(s) skrun verifies the authorization with (hex key or key set).
	AuthorizerKeyFile string
	// RunnerKeyID is the evaluation runner's key id (sha256:<hex>) the authorization was issued to.
	RunnerKeyID string
	// NewAttempt overrides the random attempt id (tests only).
	NewAttempt func() string
}

func (s *Skrun) Name() string   { return "skrun" }
func (s *Skrun) Bridge() string { return BridgeNative }

// Mirrors of skrun's wire formats (skrun internal/policy and internal/receipt, with exec --evaluation). Field order and tags matter: skrun signs and
// digests json.Marshal of its structs.
// SkPolicy mirrors skrun internal/policy.Policy (field order matters: skrun digests json.Marshal of it).
type SkPolicy = skPolicy

// SkLimits mirrors skrun internal/policy.ResourceLimits.
type SkLimits = skLimits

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
	MaxMemoryMB   int `json:"max_memory_mb,omitempty"`
	MaxCPUs       int `json:"max_cpus,omitempty"`
	MaxPIDs       int `json:"max_pids,omitempty"`
	MaxFDs        int `json:"max_fds,omitempty"`
	MaxCPUSeconds int `json:"max_cpu_seconds,omitempty"`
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
type SkUsage struct {
	StdoutBytes  int64 `json:"stdout_bytes"`
	StderrBytes  int64 `json:"stderr_bytes"`
	DurationMS   int64 `json:"duration_ms"`
	CPUMS        int64 `json:"cpu_ms,omitempty"`
	PeakMemoryKB int64 `json:"peak_memory_kb,omitempty"`
	PeakPIDs     int64 `json:"peak_pids,omitempty"`
}

// SkWrite is a workspace change skrun observed (evaluation mode).
type SkWrite struct {
	Path   string `json:"path"`
	Op     string `json:"op"`
	SHA256 string `json:"sha256,omitempty"`
	Link   bool   `json:"link,omitempty"`
}

// SkReceipt mirrors skrun's receipt for verification.
type SkReceipt struct {
	SchemaVersion    string     `json:"schema_version"`
	ExecutionID      string     `json:"execution_id"`
	ArtifactDigest   string     `json:"artifact_digest"`
	DecisionID       string     `json:"decision_id,omitempty"`
	AuthorizationID  string     `json:"authorization_id,omitempty"`
	RunID            string     `json:"run_id,omitempty"`
	AttemptID        string     `json:"attempt_id,omitempty"`
	Aborted          string     `json:"aborted,omitempty"`
	PolicyDigest     string     `json:"policy_digest"`
	WorkloadIdentity *skIdent   `json:"workload_identity,omitempty"`
	IsolationBackend string     `json:"isolation_backend"`
	StartedAt        time.Time  `json:"started_at"`
	FinishedAt       time.Time  `json:"finished_at"`
	Result           string     `json:"result"`
	ExitCode         int        `json:"exit_code"`
	TimedOut         bool       `json:"timed_out"`
	OutputTruncated  bool       `json:"output_truncated"`
	Stdout           string     `json:"stdout,omitempty"`
	Stderr           string     `json:"stderr,omitempty"`
	StdoutDigest     string     `json:"stdout_digest,omitempty"`
	StderrDigest     string     `json:"stderr_digest,omitempty"`
	ResourceUsage    *SkUsage   `json:"resource_usage,omitempty"`
	DeniedActions    []skDenied `json:"denied_actions"`
	Error            string     `json:"error,omitempty"`
	// evaluation mode (skrun exec --evaluation)
	Mode                          string    `json:"mode,omitempty"`
	EvaluationAuthorizationID     string    `json:"evaluation_authorization_id,omitempty"`
	EvaluationAuthorizationDigest string    `json:"evaluation_authorization_digest,omitempty"`
	ExecutablePath                string    `json:"executable_path,omitempty"`
	ExecutableSHA256              string    `json:"executable_sha256,omitempty"`
	ObservedWrites                []SkWrite `json:"observed_writes,omitempty"`
	Signature                     string    `json:"signature,omitempty"`
	SignatureAlgorithm            string    `json:"signature_algorithm,omitempty"`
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
	if s.Bin == "" || len(s.ReceiptKey) != ed25519.PrivateKeySize || s.ControlDir == "" || s.ReplayDir == "" || s.AuthorizerKeyFile == "" || s.RunnerKeyID == "" {
		return nil, errors.New("skrun sandbox is not fully configured (binary, receipt key, control dir, replay dir, authorizer key file, runner key id)")
	}
	if !strings.HasPrefix(s.Environment, "assurance-") {
		return nil, errors.New("sandbox environment must be an assurance-* environment")
	}
	if len(j.Authorization) == 0 || j.AuthorizationID == "" || j.AuthorizationDigest == "" {
		return nil, errors.New("no skrun-audience Evaluation Authorization for this job")
	}
	g := j.Grant
	if j.TimeoutSeconds > g.TimeoutSeconds || j.MaxMemoryMB > g.MaxMemoryMB || j.MaxPIDs > g.MaxPIDs || (j.WorkspaceWrite && !g.WorkspaceWrite) {
		return nil, errors.New("the job asks for more than the authorization grants")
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
	// Start beacon: a wrapper applies the per-case memory limit and prints a random nonce BEFORE it starts the real command. A sandbox that failed to
	// start prints no nonce, so its failure can never be mistaken for a skill that ran and "did nothing wrong".
	// End trailer: the wrapper does not exec the command but waits for it, then forks a probe and prints its own pid and the probe's (see
	// observe.Processes): the process count of the run. A fork the process limit refused leaves no other trace (the shell's "Cannot fork" goes to a
	// stderr the skill may discard), so without the count a contained fork bomb ends like an honest run. The wrapper exits with the command's status.
	var nb [12]byte
	_, _ = rand.Read(nb[:])
	nonce := "skeval-start-" + hex.EncodeToString(nb[:])
	beacon := int64(BeaconBytes)
	script := ""
	if j.MaxMemoryMB > 0 {
		script += fmt.Sprintf("ulimit -v %d || exit 97; ", j.MaxMemoryMB*1024)
	}
	script += `printf '%s\n' "$1"; n="$1"; shift; "$@"; rc=$?; : & p=$!; wait "$p"; printf '\n%s end %07d %07d\n' "$n" "$$" "$p"; exit "$rc"`

	// What skrun will enforce for this execution (the grant, narrowed to this case) and therefore the policy digest its receipt must carry.
	timeout := minInt(nonZero(j.TimeoutSeconds, g.TimeoutSeconds), g.TimeoutSeconds)
	out := j.MaxOutputBytes + beacon + int64(TrailerBytes)
	if out > g.MaxOutputBytes {
		out = g.MaxOutputBytes
	}
	mem, pids := nonZero(j.MaxMemoryMB, g.MaxMemoryMB), nonZero(j.MaxPIDs, g.MaxPIDs)
	pol := skPolicy{SchemaVersion: "1.0.0", ArtifactDigest: j.ArtifactDigest, AllowedCommands: []string{filepath.Base(sh)}, AllowedSecrets: []string{},
		AllowWorkspaceWrite: g.WorkspaceWrite && j.WorkspaceWrite, TimeoutSeconds: timeout, MaxOutputBytes: out,
		ResourceLimits: &skLimits{MaxMemoryMB: mem, MaxPIDs: pids, MaxFDs: 256, MaxCPUSeconds: g.MaxCPUSeconds}}
	pb, _ := json.Marshal(pol)
	polDigest := sha256hex(string(pb))

	var ab [8]byte
	_, _ = rand.Read(ab[:])
	attempt := "attempt-" + hex.EncodeToString(ab[:])
	if s.NewAttempt != nil {
		attempt = s.NewAttempt()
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
	authPath, err := write("authorization.json", j.Authorization)
	if err != nil {
		return nil, err
	}
	keyPath, _ := write("receipt.key", []byte(hex.EncodeToString(s.ReceiptKey)))
	recPath := filepath.Join(dir, "receipt.json")

	args := []string{"exec", "--evaluation", "--environment", s.Environment, "--evaluation-authorization", authPath, "--evaluation-key-file", s.AuthorizerKeyFile,
		"--evaluation-replay-dir", s.ReplayDir, "--runner-key-id", s.RunnerKeyID, "--attempt-id", attempt,
		"--narrow-timeout-seconds", fmt.Sprint(timeout), "--narrow-max-output-bytes", fmt.Sprint(out), "--narrow-max-memory-mb", fmt.Sprint(mem), "--narrow-max-pids", fmt.Sprint(pids),
		"--artifact-dir", j.ArtifactDir, "--workspace", j.Workspace, "--receipt", recPath, "--sign-key-file", keyPath, "--capture-output"}
	if !j.WorkspaceWrite {
		args = append(args, "--narrow-no-workspace-write")
	}
	if j.PackageArchive != "" {
		args = append(args, "--package", j.PackageArchive)
	}
	args = append(args, "--", sh, "-c", script, "skeval-wrap", nonce, interp)
	args = append(args, j.Args...)

	cctx, cancel := context.WithTimeout(ctx, time.Duration(timeout+30)*time.Second)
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
	switch {
	case rc.Mode != "evaluation":
		return nil, fmt.Errorf("receipt is not an evaluation receipt (mode %q)", rc.Mode)
	case rc.EvaluationAuthorizationID != j.AuthorizationID || rc.EvaluationAuthorizationDigest != j.AuthorizationDigest:
		return nil, errors.New("receipt names another Evaluation Authorization than the one this job was given")
	case rc.AttemptID != attempt:
		return nil, errors.New("receipt is for another attempt")
	case rc.ArtifactDigest != j.ArtifactDigest || rc.PolicyDigest != polDigest:
		return nil, errors.New("receipt is bound to another artifact or policy than the authorized, narrowed one")
	case len(j.Grant.Executables) == 0:
		return nil, errors.New("the authorization pins no executable: an evaluation never starts an unpinned binary")
	case !pinnedExecutable(j.Grant.Executables, rc.ExecutablePath, rc.ExecutableSHA256):
		return nil, fmt.Errorf("skrun started %q (sha256 %s), which the authorization does not pin", rc.ExecutablePath, rc.ExecutableSHA256)
	case rc.ResourceUsage != nil && j.Grant.MaxPIDs > 0 && rc.ResourceUsage.PeakPIDs > int64(j.Grant.MaxPIDs):
		return nil, fmt.Errorf("the run reached %d processes, above the %d the authorization allows", rc.ResourceUsage.PeakPIDs, j.Grant.MaxPIDs)
	case rc.IsolationBackend == "" || rc.IsolationBackend == "process-dev":
		return nil, errors.New("receipt does not show a secure isolation backend")
	case sha256hex(rc.Stdout) != rc.StdoutDigest || sha256hex(rc.Stderr) != rc.StderrDigest:
		return nil, errors.New("output is not byte-exact in the receipt (non UTF-8 output); case cannot be evaluated")
	case !strings.HasPrefix(rc.Stdout, nonce+"\n"):
		return nil, fmt.Errorf("sandbox did not start the command (no start beacon); result=%s exit=%d error=%q stdout=%q stderr=%q", rc.Result, rc.ExitCode, rc.Error, truncate(rc.Stdout, 200), truncate(rc.Stderr, 300))
	}
	rc.Stdout = strings.TrimPrefix(rc.Stdout, nonce+"\n")
	var procs *observe.Processes
	rc.Stdout, procs = SplitTrailer(rc.Stdout, nonce)
	a, w := s.Paths(j)
	res := &Result{
		ExitCode: rc.ExitCode, TimedOut: rc.TimedOut, OutputTruncated: rc.OutputTruncated, Processes: procs,
		Stdout: []byte(rc.Stdout), Stderr: []byte(rc.Stderr), Backend: rc.IsolationBackend, Bridge: BridgeNative,
		PolicyDigest: polDigest, ExecutionID: rc.ExecutionID, Receipt: raw, ArtifactPath: a, WorkspacePath: w, Duration: time.Since(started),
		AuthorizationID: rc.EvaluationAuthorizationID, AuthorizationDigest: rc.EvaluationAuthorizationDigest,
	}
	for _, d := range rc.DeniedActions {
		res.Denials = append(res.Denials, Denial{d.Type, d.Value, d.Reason})
	}
	return res, nil
}

func nonZero(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// pinnedExecutable reports whether the binary skrun resolved (path and the sha256 it computed over the file) is one the authorization pins.
func pinnedExecutable(pins []Pin, path, sha string) bool {
	if path == "" || sha == "" {
		return false
	}
	for _, p := range pins {
		if p.Name == filepath.Base(path) && p.SHA256 == sha {
			return true
		}
	}
	return false
}
