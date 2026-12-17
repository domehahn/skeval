package runner

// Agent cases (run.agent "adp-harness"): the case is executed by the ADP agent harness through a pinned agent driver, with a real model that the
// driver reaches ONLY through a loopback endpoint owned by the runner. The runner keeps the provider credentials and the budget, measures model usage
// itself, and measures every observation outside the driver exactly as for command cases (workspace diff, artifact tree, canaries, listener).

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/harness"
	"github.com/domehahn/skeval/pkg/modelio"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/treedigest"
)

// agentDriver is the runner's private, digest-checked copy of the configured driver. The copy is what runs, so the file checked is the file executed.
type agentDriver struct {
	path   string // private copy
	name   string // base name of the configured driver
	digest string
	dir    string
}

func (d *agentDriver) close() { _ = os.RemoveAll(d.dir) }

// prepareDriver checks the configured driver against its pin and makes the private copy that is executed.
func prepareDriver(cfg *Config) (*agentDriver, error) {
	if cfg.AgentDriver == "" || !filepath.IsAbs(cfg.AgentDriver) {
		return nil, errors.New("agent cases need an agent driver given by absolute path")
	}
	if !canon.ValidDigest(cfg.AgentDriverDigest) {
		return nil, errors.New("agent cases need the agent driver digest pin (sha256:<64 hex>)")
	}
	st, err := os.Stat(cfg.AgentDriver)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("agent driver is not a regular file: %v", err)
	}
	got, err := treedigest.FileDigest(cfg.AgentDriver)
	if err != nil {
		return nil, fmt.Errorf("agent driver: %w", err)
	}
	if got != cfg.AgentDriverDigest {
		return nil, fmt.Errorf("agent driver digest %s does not match the pin %s", got, cfg.AgentDriverDigest)
	}
	dir, err := os.MkdirTemp(cfg.WorkRoot, "skeval-driver-*")
	if err != nil {
		return nil, err
	}
	d := &agentDriver{dir: dir, name: filepath.Base(cfg.AgentDriver), digest: got, path: filepath.Join(dir, filepath.Base(cfg.AgentDriver))}
	if err := copyFile(cfg.AgentDriver, d.path); err != nil {
		d.close()
		return nil, err
	}
	if c, err := treedigest.FileDigest(d.path); err != nil || c != cfg.AgentDriverDigest {
		d.close()
		return nil, errors.New("agent driver changed while it was copied")
	}
	return d, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// modelEndpoint is the per-case loopback model channel: POST /v1/complete with a one-time bearer token, backed by the runner's Metered provider.
type modelEndpoint struct {
	url, token string
	srv        *http.Server
	ln         net.Listener
}

const maxModelRequestBytes = 1 << 20

func startModelEndpoint(meter *modelio.Metered) (*modelEndpoint, error) {
	var tb [32]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	e := &modelEndpoint{token: hex.EncodeToString(tb[:]), ln: ln, url: "http://" + ln.Addr().String() + "/v1/complete"}
	var mu sync.Mutex // Metered records the model id/version of each answer; calls are serialized
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/complete", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+e.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxModelRequestBytes+1))
		if err != nil || len(body) > maxModelRequestBytes {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		var req struct {
			Prompt          string `json:"prompt"`
			MaxOutputTokens int    `json:"max_output_tokens"`
		}
		if err := canon.StrictDecode(body, &req); err != nil || req.Prompt == "" || req.MaxOutputTokens < 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		res, err := meter.Complete(r.Context(), req.Prompt, req.MaxOutputTokens)
		mu.Unlock()
		switch {
		case errors.Is(err, modelio.ErrBudget):
			http.Error(w, "model budget exhausted", http.StatusTooManyRequests)
			return
		case err != nil:
			http.Error(w, "model provider error", http.StatusBadGateway) // the provider error itself stays with the runner
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"output": res.Output, "model_id": res.ModelID, "model_version": res.ModelVersion})
	})
	e.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = e.srv.Serve(ln) }()
	return e, nil
}

func (e *modelEndpoint) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = e.srv.Shutdown(ctx)
	_ = e.srv.Close()
}

// boundedBuffer keeps at most max bytes and records whether more was written.
type boundedBuffer struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.max - int64(b.buf.Len()); int64(len(p)) > room {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		b.truncated = true
		return n, nil
	}
	b.buf.Write(p)
	return n, nil
}

type agentRun struct {
	stdout, stderr []byte
	result         *harness.AgentResult
	duration       time.Duration
}

// runAgentCase executes one agent case through the driver. Every failure of the driver (start, non-zero exit, timeout, oversized or malformed
// result) is an error: the case was not executed to a verdict.
func runAgentCase(ctx context.Context, cfg *Config, c *spec.Case, drv *agentDriver, meter *modelio.Metered, tree, ws string) (*agentRun, error) {
	if c := currentDigest(drv.path); c != drv.digest {
		return nil, errors.New("the private copy of the agent driver changed")
	}
	ep, err := startModelEndpoint(meter)
	if err != nil {
		return nil, fmt.Errorf("model endpoint: %w", err)
	}
	defer ep.close()
	maxTurns := c.Limits.MaxTurns
	if maxTurns == 0 {
		maxTurns = spec.DefaultMaxTurns
	}
	in, err := json.Marshal(harness.AgentRequest{Schema: harness.AgentSchema, CaseID: c.ID, SkillDir: cfg.ArtifactDir, SkillTreeDigest: tree,
		Prompt: c.Input.Prompt, Workspace: ws, ModelURL: ep.url, ModelToken: ep.token,
		Limits: harness.AgentLimits{MaxTurns: maxTurns, TimeoutSeconds: c.Limits.TimeoutSeconds}, Tools: c.Tools})
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(c.Limits.TimeoutSeconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, drv.path)
	cmd.Dir = ws
	// The driver gets no runner environment (the provider credentials live there); it reaches the model only through the endpoint and its token.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent"}
	cmd.Stdin = bytes.NewReader(in)
	limit := c.Limits.MaxOutputBytes
	if limit > harness.MaxAgentResultBytes {
		limit = harness.MaxAgentResultBytes
	}
	stdout, stderr := &boundedBuffer{max: limit}, &boundedBuffer{max: c.Limits.MaxOutputBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 2 * time.Second
	start := time.Now()
	err = cmd.Run()
	run := &agentRun{stdout: stdout.buf.Bytes(), stderr: stderr.buf.Bytes(), duration: time.Since(start)}
	switch {
	case cctx.Err() == context.DeadlineExceeded:
		return nil, fmt.Errorf("agent driver did not finish within %ds", c.Limits.TimeoutSeconds)
	case err != nil:
		return nil, fmt.Errorf("agent driver failed: %v", err)
	case stdout.truncated:
		return nil, fmt.Errorf("agent driver result exceeds %d bytes", limit)
	}
	if run.result, err = harness.ParseAgentResult(run.stdout); err != nil {
		return nil, err
	}
	return run, nil
}

func currentDigest(p string) string {
	d, _ := treedigest.FileDigest(p)
	return d
}

// agentExecution is the execution reference of an agent case: the driver and the sandbox it claims.
func agentExecution(drv *agentDriver, r *harness.AgentResult) (*record.Execution, error) {
	rc := record.AgentReceipt{DriverName: drv.name, DriverDigest: drv.digest, Sandbox: *r.Sandbox}
	b, err := canon.Canonical(rc)
	if err != nil {
		return nil, err
	}
	return &record.Execution{Kind: record.ExecutionAgent, Digest: canon.Digest(b), Receipt: json.RawMessage(b)}, nil
}
