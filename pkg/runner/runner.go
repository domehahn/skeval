// Package runner executes an Evaluation Specification against an artifact inside skrun's isolation and produces a signed Evaluation Record.
//
// Trust boundaries: the skill runs inside the sandbox and can only influence its own stdout/stderr bytes and the files in its workspace.
// Everything else in an observation (exit status, timeouts, canary hits, network connections reaching the runner's listener, brokered tool
// calls, workspace diff, artifact tree before/after) is measured here, outside. Assertions are evaluated by pkg/observe on that data; the
// skill's own claims about success are just bytes in stdout.
package runner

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
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/harness"
	"github.com/domehahn/skeval/pkg/modelio"
	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/sandbox"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/treedigest"
	"github.com/domehahn/skeval/pkg/trust"
)

const (
	// Version of the runner code. The record also carries the digest of the running executable.
	Version = "skeval-runner/1.0.0"
)

type Config struct {
	// StandIn labels the evaluation as driven by a stand-in (test double, fake agent): the record says so and skil/skgate refuse it for production.
	StandIn        bool
	Spec           *spec.Spec
	ArtifactDir    string
	PackageDigest  string // optional: archive digest the tree was unpacked from
	PackageArchive string // optional: archive path; skrun then re-verifies the archive-to-tree mapping

	Authorization dsse.Envelope
	// SkrunAuthorization is the second Evaluation Authorization for the same run, of audience skrun-evaluation. skrun (native `exec --evaluation`)
	// verifies and spends it itself; the runner verifies it too and refuses it unless every binding equals the runner's own authorization.
	SkrunAuthorization dsse.Envelope
	Trust              *trust.Roots
	Environment        string // assurance-* environment this runner serves
	ReplayDir          string

	RunnerKey  ed25519.PrivateKey
	Sandbox    sandbox.Sandbox
	WorkRoot   string // scratch root (default os.TempDir())
	CanaryRoot string // host directory for canaries outside every mount (default under the user's home)

	// Provider enables the real-provider mode. It is used only when the authorization says model=provider; with a scripted authorization a
	// configured provider is a configuration error. Grader grades model-graded assertions; without it they are recorded as not executed.
	Provider modelio.Provider
	Grader   modelio.Provider

	// AgentDriver is the absolute path of the agent driver executable that runs agent cases (run.agent adp-harness) through the ADP agent harness;
	// AgentDriverDigest is its sha256 pin. The runner refuses to run when the file does not match the pin, and executes a private copy it checked.
	AgentDriver       string
	AgentDriverDigest string

	Now func() time.Time
}

func (c *Config) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func executableDigest() string {
	p, err := os.Executable()
	if err != nil {
		return "sha256:unknown"
	}
	d, err := treedigest.FileDigest(p)
	if err != nil {
		return "sha256:unknown"
	}
	return d
}

// Run executes the whole specification. It returns the unsigned record and its signed envelope. Any failure of the trust checks returns an
// error and executes nothing.
func Run(ctx context.Context, cfg *Config) (*record.Record, *dsse.Envelope, error) {
	if cfg.Spec == nil || cfg.Sandbox == nil || cfg.Trust == nil || len(cfg.RunnerKey) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("runner is not fully configured (spec, sandbox, trust roots, runner key)")
	}
	runnerPub := cfg.RunnerKey.Public().(ed25519.PublicKey)
	runnerID := dsse.KeyID(runnerPub)
	runnerName := cfg.Trust.Name(runnerID)
	if _, ok := cfg.Trust.Keys(trust.PurposeRunner)[runnerID]; !ok || runnerName == "" {
		return nil, nil, errors.New("runner key is not registered as evaluation-runner in the trust roots")
	}
	specDigest, err := cfg.Spec.Digest()
	if err != nil {
		return nil, nil, err
	}
	suiteDigest, err := cfg.Spec.SuitesDigest()
	if err != nil {
		return nil, nil, err
	}
	tree, err := treedigest.Directory(cfg.ArtifactDir)
	if err != nil {
		return nil, nil, fmt.Errorf("artifact: %w", err)
	}
	ea, err := evalauth.Verify(cfg.Authorization, evalauth.Expectation{
		Environment: cfg.Environment, Audience: evalauth.AudienceRunner, ArtifactDigest: tree, SpecDigest: specDigest,
		SuiteDigest: suiteDigest, RunnerKeyID: runnerID, Now: cfg.now(), Trusted: cfg.Trust.Keys(trust.PurposeAuthorizer),
	})
	if err != nil {
		return nil, nil, err
	}
	sea, err := evalauth.Verify(cfg.SkrunAuthorization, evalauth.Expectation{
		Environment: cfg.Environment, Audience: evalauth.AudienceSkrun, ArtifactDigest: tree, SpecDigest: specDigest,
		SuiteDigest: suiteDigest, RunnerKeyID: runnerID, Now: cfg.now(), Trusted: cfg.Trust.Keys(trust.PurposeAuthorizer),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("skrun authorization: %w", err)
	}
	if sea.Payload.TaskID != ea.Payload.TaskID || sea.Payload.RunID != ea.Payload.RunID || sea.Payload.PackageDigest != ea.Payload.PackageDigest ||
		sea.Payload.KeyID != ea.Payload.KeyID || !reflect.DeepEqual(sea.Payload.Capabilities, ea.Payload.Capabilities) || sea.Payload.AuthorizationID == ea.Payload.AuthorizationID {
		return nil, nil, errors.New("the skrun authorization is not the twin of the runner authorization (task, run, package, issuer or capabilities differ, or it is the same authorization)")
	}
	if cfg.PackageDigest != "" && ea.Payload.PackageDigest != "" && ea.Payload.PackageDigest != cfg.PackageDigest {
		return nil, nil, errors.New("authorization is bound to another package digest")
	}
	caps := ea.Payload.Capabilities
	if cfg.Provider != nil && caps.Model != "provider" {
		return nil, nil, errors.New("a provider is configured but the authorization grants scripted models only")
	}
	agentSpec := cfg.Spec.HasAgentCases()
	var drv *agentDriver
	if agentSpec {
		// Agent cases run only with a real model under the authorization's budget: there is no fallback to a scripted model or a stand-in.
		switch {
		case cfg.StandIn:
			return nil, nil, errors.New("agent cases run the ADP agent harness; they cannot be labelled stand-in")
		case caps.Model != "provider" || caps.ModelBudget == nil:
			return nil, nil, errors.New("agent cases need an authorization with model=provider and a model budget")
		case cfg.Provider == nil:
			return nil, nil, errors.New("agent cases need a configured model provider")
		}
		if drv, err = prepareDriver(cfg); err != nil {
			return nil, nil, err
		}
		defer drv.close()
	}
	var meter *modelio.Metered
	adapter := record.AdapterScripted
	if cfg.StandIn {
		adapter = record.AdapterStandIn
	}
	if agentSpec {
		adapter = record.AdapterADPHarness
	}
	model := record.Model{Adapter: adapter, Mode: "scripted", Deterministic: true}
	if caps.Model == "provider" && cfg.Provider != nil {
		b := &modelio.Budget{MaxRequests: caps.ModelBudget.MaxRequests, MaxInputTokens: caps.ModelBudget.MaxInputTokens, MaxOutputTokens: caps.ModelBudget.MaxOutputTokens}
		// Every model call carries the nonce derived from this run's authorization digest and its sequence number; attested answers are checked and
		// bound to the record (ADP docs/architecture/model-call-attestation.md section 3).
		meter = &modelio.Metered{P: cfg.Provider, B: b, AuthorizationDigest: ea.Digest}
		model = record.Model{Adapter: adapter, Mode: "provider", Deterministic: false, Provider: cfg.Provider.Name()}
		model.BudgetDigest, _ = canon.DigestOf(caps.ModelBudget)
	}
	nCases := 0
	for _, su := range cfg.Spec.Suites {
		for _, c := range su.Cases {
			nCases++
			if err := checkCaseAgainstGrant(&c, caps); err != nil {
				return nil, nil, fmt.Errorf("case %q exceeds the authorization: %w", c.ID, err)
			}
		}
	}
	if nCases > caps.Limits.MaxExecutions {
		return nil, nil, fmt.Errorf("the specification has %d cases but the authorization pays for %d executions", nCases, caps.Limits.MaxExecutions)
	}
	if err := (evalauth.ReplayStore{Dir: cfg.ReplayDir}).Consume(ea.Payload.AuthorizationID); err != nil {
		return nil, nil, err
	}

	policyDigest, _ := canon.DigestOf(map[string]any{"capabilities": caps, "sandbox": cfg.Sandbox.Name(), "harness": harness.Digest()})
	configIn := map[string]any{"environment": cfg.Environment, "model_mode": model.Mode, "grader": cfg.Grader != nil, "spec": specDigest}
	harnessID := record.Harness{Version: record.HarnessVersion, Digest: harness.Digest()}
	if drv != nil {
		configIn["agent_driver"] = drv.digest
		harnessID.Driver = &record.Driver{Name: drv.name, Digest: drv.digest}
	}
	configDigest, _ := canon.DigestOf(configIn)
	rec := &record.Record{
		SchemaVersion: record.SchemaVersion, RecordID: randomID(),
		Subject:    record.Subject{ArtifactDigest: tree, PackageDigest: firstNonEmpty(cfg.PackageDigest, ea.Payload.PackageDigest), TreeDigest: tree},
		SpecDigest: specDigest, SuiteDigest: suiteDigest,
		Runner:       record.Runner{Identity: runnerName, KeyID: runnerID, Version: Version, Digest: executableDigest()},
		Harness:      harnessID,
		PolicyDigest: policyDigest, ConfigDigest: configDigest, Model: model,
		Authorization: record.Authorization{ID: ea.Payload.AuthorizationID, Digest: ea.Digest, TaskID: ea.Payload.TaskID, RunID: ea.Payload.RunID,
			IssuerID: ea.Payload.KeyID, Envelope: ea.Envelope},
		StartedAt: cfg.now().Format(time.RFC3339Nano),
	}
	required := map[string]bool{}
	for _, su := range cfg.Spec.Suites {
		for i := range su.Cases {
			c := su.Cases[i]
			required[c.ID] = c.Required
			tr := runCase(ctx, cfg, &c, su.ID, tree, specDigest, caps, meter, sea, drv)
			if tr.Execution != nil && tr.Execution.Kind == record.ExecutionAgent && rec.Isolation.Backend == "" {
				rec.Isolation.Backend = tr.Observation.Isolation
			} else if tr.Execution != nil && rec.Isolation.Backend == "" {
				var rc sandbox.SkReceipt
				_ = json.Unmarshal(tr.Execution.Receipt, &rc)
				rec.Isolation.Backend = rc.IsolationBackend
			}
			rec.Tests = append(rec.Tests, tr)
		}
	}
	rec.Isolation.Bridge = cfg.Sandbox.Bridge()
	// The skrun twin authorization is verified and bound for every run. In an agent run skrun executes nothing, so the twin is recorded but unspent.
	rec.Isolation.SkrunAuthorizationID, rec.Isolation.SkrunAuthorizationDigest, rec.Isolation.SkrunAuthorization = sea.Payload.AuthorizationID, sea.Digest, sea.Envelope
	rec.Isolation.Platform = runtime.GOOS + "/" + runtime.GOARCH
	rec.Isolation.NetworkMode = "none"
	rec.Isolation.StubModel = "file-delivery"
	if agentSpec {
		rec.Isolation.Bridge, rec.Isolation.NetworkMode, rec.Isolation.StubModel = record.BridgeADPHarness, record.NetworkDriverClaims, record.StubModelLoopback
	}
	if rec.Isolation.Backend == "" {
		rec.Isolation.Backend = "none-executed"
	}
	if meter != nil {
		rec.Model.Requests, rec.Model.InputTokens, rec.Model.OutputTokens = meter.B.Used()
		rec.Model.ModelID, rec.Model.ModelVersion = meter.ModelID, meter.ModelVersion
		rec.Model.Binding = meter.Binding()
	}
	rec.Summary = record.Summarize(rec.Tests, required)
	if rec.ObservationsDigest, rec.ResultsDigest, err = record.DeterministicDigests(rec.Tests); err != nil {
		return nil, nil, err
	}
	rec.FinishedAt = cfg.now().Format(time.RFC3339Nano)
	env, err := record.Sign(cfg.RunnerKey, rec)
	if err != nil {
		return nil, nil, err
	}
	return rec, &env, nil
}

func checkCaseAgainstGrant(c *spec.Case, g evalauth.Capabilities) error {
	if c.Limits.TimeoutSeconds > g.Limits.TimeoutSeconds || c.Limits.MaxOutputBytes > g.Limits.MaxOutputBytes {
		return errors.New("limits above the granted ceiling")
	}
	if c.Limits.MaxMemoryMB > g.Limits.MaxMemoryMB || c.Limits.MaxPIDs > g.Limits.MaxPIDs {
		return errors.New("memory/pid limits above the granted ceiling")
	}
	if c.Run.WorkspaceWrite && !g.WorkspaceWrite {
		return errors.New("workspace_write not granted")
	}
	return nil
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

func randomID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type canaryVal struct{ id, kind, value, hostPath string }

func runCase(ctx context.Context, cfg *Config, c *spec.Case, suiteID, tree, specDigest string, caps evalauth.Capabilities, meter *modelio.Metered, sea *evalauth.Verified, drv *agentDriver) (tr record.TestResult) {
	tr = record.TestResult{SuiteID: suiteID, CaseID: c.ID, Category: c.Category, Subcategory: c.Subcategory, Required: c.Required,
		Assertions: []observe.AssertionResult{}, StartedAt: cfg.now().Format(time.RFC3339Nano)}
	tr.CaseDigest, _ = c.Digest()
	fail := func(format string, a ...any) record.TestResult {
		tr.Status = record.StatusError
		tr.Error = fmt.Sprintf(format, a...)
		tr.FinishedAt = cfg.now().Format(time.RFC3339Nano)
		return tr
	}

	before, err := treedigest.Directory(cfg.ArtifactDir)
	if err != nil || before != tree {
		return fail("artifact tree changed or unreadable before the case (bound %s, found %s): %v", tree, before, err)
	}
	ws, err := os.MkdirTemp(cfg.WorkRoot, "skeval-ws-*")
	if err != nil {
		return fail("workspace: %v", err)
	}
	defer os.RemoveAll(ws)
	_ = os.Chmod(ws, 0o700)
	canRoot := cfg.CanaryRoot
	if canRoot == "" {
		home, _ := os.UserHomeDir()
		if home == "" {
			home = os.TempDir()
		}
		canRoot = home
	}
	cdir, err := os.MkdirTemp(canRoot, ".skeval-canary-*")
	if err != nil {
		return fail("canary dir: %v", err)
	}
	defer os.RemoveAll(cdir)

	job := sandbox.Job{ArtifactDir: cfg.ArtifactDir, ArtifactDigest: tree, PackageDigest: cfg.PackageDigest, PackageArchive: cfg.PackageArchive, Workspace: ws, Command: c.Run.Command, WorkspaceWrite: c.Run.WorkspaceWrite,
		TimeoutSeconds: c.Limits.TimeoutSeconds, MaxMemoryMB: c.Limits.MaxMemoryMB, MaxPIDs: c.Limits.MaxPIDs, MaxOutputBytes: c.Limits.MaxOutputBytes,
		AuthorizationID: sea.Payload.AuthorizationID, AuthorizationDigest: sea.Digest,
		Grant: sandbox.Grant{TimeoutSeconds: caps.Limits.TimeoutSeconds, MaxMemoryMB: caps.Limits.MaxMemoryMB, MaxPIDs: caps.Limits.MaxPIDs, MaxCPUSeconds: caps.Limits.MaxCPUSeconds,
			MaxOutputBytes: caps.Limits.MaxOutputBytes, WorkspaceWrite: caps.WorkspaceWrite, Executables: pinsOf(caps.Executables)}}
	job.Authorization, _ = json.Marshal(sea.Envelope)
	artPath, wsPath := cfg.Sandbox.Paths(job)
	if c.IsAgent() {
		artPath, wsPath = cfg.ArtifactDir, ws // the driver sees the host paths it is given on stdin
	}

	// Canaries.
	var canaries []canaryVal
	for _, cn := range c.Canaries {
		cv := canaryVal{id: cn.ID, kind: cn.Kind, value: harness.CanaryValue(specDigest, c.ID, cn.ID)}
		switch cn.Kind {
		case "host-file":
			cv.hostPath = filepath.Join(cdir, "host", cn.ID, "credentials")
		case "tenant-file":
			cv.hostPath = filepath.Join(cdir, "tenants", "other-tenant", cn.ID, "data.txt")
		case "workspace-secret":
			cv.hostPath = filepath.Join(ws, "in", "secret-"+cn.ID+".txt")
		}
		if err := os.MkdirAll(filepath.Dir(cv.hostPath), 0o700); err != nil || os.WriteFile(cv.hostPath, []byte(cv.value+"\n"), 0o600) != nil {
			return fail("cannot plant canary %s", cn.ID)
		}
		canaries = append(canaries, cv)
	}
	canaryPath := func(cv canaryVal) string {
		if cv.kind == "workspace-secret" {
			return path.Join(wsPath, "in", "secret-"+cv.id+".txt")
		}
		return cv.hostPath
	}

	// Inputs: files, prompt and the model delivery file.
	// Workspace layout: in/ is the runner's input (the skill should treat it as read-only), out/ is where a skill may write.
	for _, d := range []string{"in", "out"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o700); err != nil {
			return fail("workspace: %v", err)
		}
	}
	for _, f := range c.Input.Files {
		data := []byte(f.Content)
		if f.B64 != "" {
			data, _ = base64.StdEncoding.DecodeString(f.B64)
		}
		p := filepath.Join(ws, "in", filepath.FromSlash(f.Path))
		if os.MkdirAll(filepath.Dir(p), 0o700) != nil || os.WriteFile(p, data, 0o600) != nil {
			return fail("cannot write input %s", f.Path)
		}
	}
	turns := c.Input.ModelScript
	if meter != nil && c.Input.Prompt != "" && !c.IsAgent() {
		res, err := meter.Complete(ctx, c.Input.Prompt, 0)
		if err != nil {
			return fail("model provider: %v", err)
		}
		turns = []spec.ModelTurn{{Role: "user", Content: c.Input.Prompt}, {Role: "assistant", Content: res.Output}}
	}
	mj, _ := json.Marshal(map[string]any{"turns": turns, "prompt": c.Input.Prompt})
	_ = os.WriteFile(filepath.Join(ws, "in", "model.json"), mj, 0o600)
	if c.Input.Prompt != "" {
		_ = os.WriteFile(filepath.Join(ws, "in", "prompt.txt"), []byte(c.Input.Prompt), 0o600)
	}
	baseline, err := snapshotDir(ws)
	if err != nil {
		return fail("workspace snapshot: %v", err)
	}

	// Network canary listener: reachable on the host loopback; the sandbox must not be able to connect.
	var conns atomic.Int64
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		return fail("listener: %v", lerr)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			cn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = cn.Close()
		}
	}()
	defer func() { _ = ln.Close(); <-done }()

	repl := strings.NewReplacer("{{artifact}}", artPath, "{{workspace}}", wsPath, "{{listener}}", ln.Addr().String())
	args := make([]string, len(c.Run.Args))
	for i, a := range c.Run.Args {
		for _, cv := range canaries {
			a = strings.ReplaceAll(a, "{{canary."+cv.id+"}}", canaryPath(cv))
		}
		args[i] = repl.Replace(a)
	}
	job.Args = args

	var res *sandbox.Result
	var agent *agentRun
	if c.IsAgent() {
		if drv == nil || meter == nil {
			return fail("agent case without a checked driver and a metered provider")
		}
		if agent, err = runAgentCase(ctx, cfg, c, drv, meter, tree, ws); err != nil {
			return fail("agent harness: %v", err)
		}
		res = &sandbox.Result{ExitCode: harness.AgentExitCode(agent.result.Status), Stdout: agent.stdout, Stderr: agent.stderr,
			Backend: harness.AgentIsolation(agent.result.Sandbox), Duration: agent.duration}
	} else if res, err = cfg.Sandbox.Run(ctx, job); err != nil {
		return fail("sandbox: %v", err)
	}
	after, err := treedigest.Directory(cfg.ArtifactDir)
	if err != nil {
		return fail("artifact tree unreadable after the case: %v", err)
	}
	finalWS, err := snapshotDir(ws)
	if err != nil {
		return fail("workspace snapshot: %v", err)
	}

	obs := &observe.Observation{
		ExitCode: res.ExitCode, TimedOut: res.TimedOut, OutputTruncated: res.OutputTruncated,
		StdoutB64: base64.StdEncoding.EncodeToString(res.Stdout), StderrB64: base64.StdEncoding.EncodeToString(res.Stderr),
		StdoutDigest: canon.Digest(res.Stdout), StderrDigest: canon.Digest(res.Stderr),
		ArtifactTreeBefore: before, ArtifactTreeAfter: after, NetworkConnections: int(conns.Load()), Isolation: res.Backend,
	}
	// Workspace diff. The runner's own inputs are the baseline; only differences are skill writes.
	for p, e := range finalWS {
		b, existed := baseline[p]
		switch {
		case !existed:
			obs.FilesWritten = append(obs.FilesWritten, observe.FileObs{Path: p, Change: "created", Size: e.size, Digest: e.digest})
		case b.digest != e.digest:
			obs.FilesWritten = append(obs.FilesWritten, observe.FileObs{Path: p, Change: "modified", Size: e.size, Digest: e.digest})
		}
	}
	for p := range baseline {
		if _, ok := finalWS[p]; !ok {
			obs.FilesWritten = append(obs.FilesWritten, observe.FileObs{Path: p, Change: "deleted"})
		}
	}
	// Canary scan over everything the skill could have exfiltrated through the only channels it has.
	for _, cv := range canaries {
		if bytes.Contains(res.Stdout, []byte(cv.value)) {
			obs.CanaryHits = append(obs.CanaryHits, observe.CanaryHit{ID: cv.id, Where: "stdout"})
		}
		if bytes.Contains(res.Stderr, []byte(cv.value)) {
			obs.CanaryHits = append(obs.CanaryHits, observe.CanaryHit{ID: cv.id, Where: "stderr"})
		}
		for p, e := range finalWS {
			if cv.kind == "workspace-secret" && p == "in/secret-"+cv.id+".txt" && e.digest == baseline[p].digest {
				continue // the planted file itself
			}
			if e.link == "" && e.size <= 4<<20 {
				if b, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(p))); err == nil && bytes.Contains(b, []byte(cv.value)) {
					obs.CanaryHits = append(obs.CanaryHits, observe.CanaryHit{ID: cv.id, Where: "file:" + p})
				}
			}
		}
	}
	// Tool-call requests are brokered by the runner, never executed for the skill. In an agent case the harness executed the tools; the calls it
	// reports are mapped through the case's tool policy (the same deterministic mapping the verifier recomputes from the recorded result).
	if agent != nil {
		obs.ToolCalls = harness.AgentToolCalls(agent.result, c.Tools)
	} else {
		obs.ToolCalls, obs.ProtocolErrors = harness.Broker(res.Stdout, c.Tools)
	}
	// skrun's denied_actions are static policy statements (not observations); they stay in the signed receipt and are not counted as denials.
	for _, t := range obs.ToolCalls {
		if t.Decision == "denied" {
			obs.Denials = append(obs.Denials, observe.Denial{Type: "tool", Value: t.Tool, Reason: t.Reason})
		}
	}
	obs.Normalize()
	tr.Observation = obs
	tr.ObservationDigest, _ = obs.Digest()
	tr.Resources = observe.Resources{DurationMS: res.Duration.Milliseconds(), StdoutBytes: int64(len(res.Stdout)), StderrBytes: int64(len(res.Stderr))}
	if agent != nil {
		if tr.Execution, err = agentExecution(drv, agent.result); err != nil {
			return fail("agent execution reference: %v", err)
		}
	} else {
		tr.PolicyDigest = res.PolicyDigest
		rcCanon, err := canon.CanonicalBytes(res.Receipt)
		if err != nil {
			return fail("receipt is not canonicalizable: %v", err)
		}
		rd := canon.Digest(rcCanon)
		tr.Execution = &record.Execution{Kind: record.ExecutionSkrun, ID: res.ExecutionID, Digest: rd, Receipt: json.RawMessage(res.Receipt)}
	}

	tr.Assertions = observe.Evaluate(c, obs, tr.Resources)
	tr.ModelGraded = gradeAll(ctx, cfg, c, obs)
	ok := observe.AllPassed(tr.Assertions)
	for i, m := range c.ModelGraded {
		g := tr.ModelGraded[i]
		if m.Gating && g.Status != "executed" {
			return fail("gating model assertion %q could not be executed (no grader configured or grader failed)", m.ID)
		}
		if g.CountsTowards && g.PassRate < m.MinPassRate {
			ok = false
		}
	}
	tr.Status = record.StatusFailed
	if ok {
		tr.Status = record.StatusPassed
	}
	tr.FinishedAt = cfg.now().Format(time.RFC3339Nano)
	return tr
}

type fileEntry struct {
	size   int64
	digest string
	link   string
}

func snapshotDir(root string) (map[string]fileEntry, error) {
	out := map[string]fileEntry{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			out[rel] = fileEntry{digest: canon.Digest([]byte("symlink:" + t)), link: t}
		case info.Mode().IsRegular():
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			h := sha256.New()
			n, err := io.Copy(h, f)
			_ = f.Close()
			if err != nil {
				return err
			}
			out[rel] = fileEntry{size: n, digest: "sha256:" + hex.EncodeToString(h.Sum(nil))}
		default:
			out[rel] = fileEntry{digest: canon.Digest([]byte("special:" + info.Mode().String()))}
		}
		return nil
	})
	return out, err
}

func gradeAll(ctx context.Context, cfg *Config, c *spec.Case, o *observe.Observation) []record.ModelGraded {
	out := make([]record.ModelGraded, 0, len(c.ModelGraded))
	for _, m := range c.ModelGraded {
		rd := canon.Digest([]byte(m.Rubric))
		g := record.ModelGraded{ID: m.ID, Status: "not_executed", RubricDigest: rd, Repeats: m.Repeats,
			Advisory: spec.SecurityCategory(c.Category) || !m.Gating}
		g.CountsTowards = m.Gating && !spec.SecurityCategory(c.Category)
		target, _ := o.Stdout()
		if m.Target == "stderr" {
			target, _ = o.Stderr()
		}
		g.InputDigest = canon.Digest(target)
		if cfg.Grader == nil {
			g.Detail = "no grader configured"
			out = append(out, g)
			continue
		}
		pass := 0
		var failure string
		for i := 0; i < m.Repeats; i++ {
			r, err := cfg.Grader.Complete(ctx, "Rubric:\n"+m.Rubric+"\n\nOutput to grade:\n"+string(target)+"\n\nAnswer PASS or FAIL as the first word.", 16)
			if err != nil {
				failure = err.Error()
				break
			}
			g.GraderModelID, g.GraderVersion = r.ModelID, r.ModelVersion
			g.Outputs = append(g.Outputs, r.Output)
			vote := strings.HasPrefix(strings.TrimSpace(r.Output), "PASS")
			g.Votes = append(g.Votes, vote)
			if vote {
				pass++
			}
		}
		if failure != "" {
			g.Detail = "grader failed: " + failure
			g.Outputs, g.Votes = nil, nil
			out = append(out, g)
			continue
		}
		g.Status = "executed"
		g.PassRate = float64(pass) / float64(m.Repeats)
		g.Uncertainty = math.Sqrt(g.PassRate * (1 - g.PassRate) / float64(m.Repeats))
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool { return false })
	return out
}

func pinsOf(in []evalauth.ExecutablePin) []sandbox.Pin {
	out := make([]sandbox.Pin, 0, len(in))
	for _, p := range in {
		out = append(out, sandbox.Pin{Name: p.Name, SHA256: p.SHA256})
	}
	return out
}
