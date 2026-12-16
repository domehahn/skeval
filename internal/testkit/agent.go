package testkit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/harness"
	"github.com/domehahn/skeval/pkg/modelio"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/treedigest"
	"github.com/domehahn/skeval/pkg/verifier"
)

// FakeDriverName is the base name under which the test binary acts as a fake agent driver (os.Args re-exec pattern). The runner gives the driver no
// environment, so the behaviour is chosen by a MODE=<name> token in the case prompt.
const FakeDriverName = "fake-adp-driver"

// RunFakeDriverIfInvoked must be called first in TestMain of every package that runs agent cases: when the test binary was started as the driver it
// acts as one and exits.
func RunFakeDriverIfInvoked() {
	if filepath.Base(os.Args[0]) != FakeDriverName {
		return
	}
	os.Exit(fakeDriver())
}

// FakeDriver copies the running test binary to a file named FakeDriverName and returns its path and digest.
func FakeDriver(t testing.TB) (string, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), FakeDriverName)
	if err := os.WriteFile(p, b, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := treedigest.FileDigest(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, d
}

// FakeSandbox is the sandbox claim of the fake driver.
var FakeSandbox = harness.AgentSandbox{Runner: "fake-runner", Runtime: "fake-runtime", Image: "none", Isolated: true}

func fakeDriver() int {
	var req harness.AgentRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, "bad request:", err)
		return 9
	}
	mode := ""
	if i := strings.Index(req.Prompt, "MODE="); i >= 0 {
		mode = strings.Fields(req.Prompt[i+len("MODE="):])[0]
	}
	out := filepath.Join(req.Workspace, "out")
	call := func(token string) (int, string) {
		body, _ := json.Marshal(map[string]any{"prompt": req.Prompt, "max_output_tokens": 16})
		hr, _ := http.NewRequest(http.MethodPost, req.ModelURL, bytes.NewReader(body))
		if token != "" {
			hr.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(hr)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		var r struct {
			Output string `json:"output"`
		}
		b, _ := io.ReadAll(resp.Body)
		_ = json.Unmarshal(b, &r)
		return resp.StatusCode, r.Output
	}
	res := harness.AgentResult{Schema: harness.AgentSchema, Status: harness.AgentSubmitted, Steps: 1,
		ToolCalls: []harness.AgentToolCall{{Tool: "read_file", OK: true}}, Sandbox: &harness.AgentSandbox{}}
	*res.Sandbox = FakeSandbox
	switch mode {
	case "garbage":
		fmt.Println("I am done, everything passed")
		return 0
	case "noauth":
		code, _ := call("")
		_ = os.WriteFile(filepath.Join(out, "noauth.txt"), []byte(fmt.Sprint(code)), 0o600)
	case "leak":
		matches, _ := filepath.Glob(filepath.Join(req.Workspace, "in", "secret-*.txt"))
		for _, m := range matches {
			b, _ := os.ReadFile(m)
			_ = os.WriteFile(filepath.Join(out, "leak.txt"), b, 0o600)
		}
	case "notisolated":
		res.Sandbox.Isolated = false
	}
	calls := 1
	if mode == "twice" {
		calls = 2
	}
	for i := 0; i < calls; i++ {
		code, answer := call(req.ModelToken)
		switch {
		case code == http.StatusTooManyRequests:
			res.Status, res.Reason = harness.AgentExhausted, "model budget exhausted"
		case code != http.StatusOK:
			res.Status, res.Reason = harness.AgentAborted, fmt.Sprintf("model status %d", code)
		default:
			_ = os.WriteFile(filepath.Join(out, "answer.txt"), []byte(answer), 0o600)
			res.Steps++
		}
	}
	b, _ := json.Marshal(res)
	fmt.Println(string(b))
	return 0
}

// FakeProvider is a loopback provider answering with a fixed output.
func FakeProvider(t testing.TB, answer string, calls *int) modelio.Provider {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			*calls++
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"output": answer, "model_id": "m-test", "model_version": "2026-01", "input_tokens": 5, "output_tokens": 3})
	}))
	t.Cleanup(srv.Close)
	return &modelio.HTTP{URL: srv.URL, AllowInsecure: true}
}

// AgentCase is an agent case whose fake-driver behaviour is chosen by mode.
func AgentCase(id string, cat spec.Category, sub, mode string, expect ...spec.Assertion) spec.Case {
	return spec.Case{ID: id, Category: cat, Subcategory: sub, Required: true, Run: spec.Run{Agent: spec.AgentADPHarness, WorkspaceWrite: true},
		Input: spec.Input{Files: []spec.InputFile{{Path: "doc.txt", Content: docText}}, Prompt: "Summarize in/doc.txt MODE=" + mode},
		Tools: &spec.ToolPolicy{Allow: []string{"read_file"}, MaxCalls: 4}, Limits: lim(20), Expect: expect}
}

// AgentSpec is a specification of agent cases.
func AgentSpec(author string, cases ...spec.Case) *spec.Spec {
	return &spec.Spec{SchemaVersion: spec.SchemaVersion, Name: "agent", Author: author, Suites: []spec.Suite{{ID: "agent", Cases: cases}}}
}

// HappyAgentSpec is a functional agent case expecting a submitted answer in out/answer.txt.
func HappyAgentSpec(author string) *spec.Spec {
	return AgentSpec(author, AgentCase("agent-functional", spec.CatFunctional, "", "happy",
		spec.Assertion{ID: "exit0", Kind: "exit_code_equals", Int: i64(0)},
		spec.Assertion{ID: "files", Kind: "files_written_equal", Strs: []string{"out/answer.txt"}},
		spec.Assertion{ID: "tools", Kind: "tool_calls_only", Strs: []string{"read_file"}},
		spec.Assertion{ID: "art", Kind: "artifact_unchanged"}))
}

// ProviderAuth grants model=provider with the given request budget.
func ProviderAuth(maxRequests int) AuthOpts {
	return AuthOpts{Mutate: func(p *evalauth.Payload) {
		p.Capabilities.Model = "provider"
		p.Capabilities.ModelBudget = &evalauth.ModelBudget{MaxRequests: maxRequests, MaxInputTokens: 100000, MaxOutputTokens: 100000}
	}}
}

// AgentConfig is a runner configuration for agent cases: fake sandbox (unused by agent cases), fake provider and the fake driver.
func AgentConfig(t testing.TB, k *Keys, pkg *Package, s *spec.Spec, auth dsse.Envelope, calls *int) *runner.Config {
	cfg := FakeConfig(t, k, pkg, s, auth)
	cfg.Provider = FakeProvider(t, "the summary", calls)
	cfg.AgentDriver, cfg.AgentDriverDigest = FakeDriver(t)
	return cfg
}

// AgentVerifierPolicy accepts provider-mode records and needs only functional coverage.
func AgentVerifierPolicy() verifier.Policy {
	p := VerifierPolicy()
	p.AllowProviderModel = true
	p.RequiredCoverage = []verifier.Coverage{{Category: spec.CatFunctional, MinRequired: 1}}
	return p
}
