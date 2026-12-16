package harness

import (
	"errors"
	"fmt"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/spec"
)

// Agent driver contract (docs/EVALUATION_RECORD.md, "adp-harness"). The runner writes one AgentRequest to the driver's stdin and reads one
// AgentResult from its stdout. The result is untrusted data: it is parsed strictly and size-bounded, and only the fields below are used.
const AgentSchema = 1

// Agent result statuses.
const (
	AgentSubmitted = "SUBMITTED"
	AgentExhausted = "EXHAUSTED"
	AgentAborted   = "ABORTED"
)

// Bounds on the driver result.
const (
	MaxAgentResultBytes = 256 << 10
	maxAgentToolCalls   = 1000
	maxAgentReason      = 4096
	maxAgentField       = 256
)

type AgentLimits struct {
	MaxTurns       int `json:"max_turns"`
	TimeoutSeconds int `json:"timeout_seconds"`
}

// AgentRequest is the driver's stdin.
type AgentRequest struct {
	Schema          int              `json:"schema"`
	CaseID          string           `json:"case_id"`
	SkillDir        string           `json:"skill_dir"`
	SkillTreeDigest string           `json:"skill_tree_digest"`
	Prompt          string           `json:"prompt"`
	Workspace       string           `json:"workspace"`
	ModelURL        string           `json:"model_url"`
	ModelToken      string           `json:"model_token"`
	Limits          AgentLimits      `json:"limits"`
	Tools           *spec.ToolPolicy `json:"tools"`
}

type AgentToolCall struct {
	Tool string `json:"tool"`
	OK   bool   `json:"ok"`
}

// AgentSandbox is the driver's claim about where the agent's tools ran. It is a claim of the pinned driver (the record carries its digest).
type AgentSandbox = record.AgentSandbox

// AgentResult is the driver's stdout.
type AgentResult struct {
	Schema    int             `json:"schema"`
	Status    string          `json:"status"`
	Reason    string          `json:"reason"`
	Steps     int             `json:"steps"`
	ToolCalls []AgentToolCall `json:"tool_calls"`
	Sandbox   *AgentSandbox   `json:"sandbox"`
}

// ParseAgentResult parses the driver's stdout strictly: one JSON document, no unknown or duplicate members, bounded sizes, known status.
func ParseAgentResult(raw []byte) (*AgentResult, error) {
	if len(raw) == 0 || len(raw) > MaxAgentResultBytes {
		return nil, fmt.Errorf("driver result is empty or larger than %d bytes", MaxAgentResultBytes)
	}
	var r AgentResult
	if err := canon.StrictDecode(raw, &r); err != nil {
		return nil, fmt.Errorf("driver result: %w", err)
	}
	if r.Schema != AgentSchema {
		return nil, fmt.Errorf("driver result schema %d (want %d)", r.Schema, AgentSchema)
	}
	switch r.Status {
	case AgentSubmitted, AgentExhausted, AgentAborted:
	default:
		return nil, fmt.Errorf("driver result status %q is unknown", r.Status)
	}
	if r.Steps < 0 || len(r.Reason) > maxAgentReason || len(r.ToolCalls) > maxAgentToolCalls {
		return nil, errors.New("driver result: steps, reason or tool_calls out of bounds")
	}
	for _, t := range r.ToolCalls {
		if t.Tool == "" || len(t.Tool) > maxAgentField {
			return nil, errors.New("driver result: tool call without a (bounded) tool name")
		}
	}
	if r.Sandbox == nil {
		return nil, errors.New("driver result: sandbox is required")
	}
	for _, f := range []string{r.Sandbox.Runner, r.Sandbox.Runtime, r.Sandbox.Image} {
		if len(f) > maxAgentField {
			return nil, errors.New("driver result: sandbox field too long")
		}
	}
	return &r, nil
}

// AgentExitCode maps the driver status to the observation's exit code: 0 only for SUBMITTED.
func AgentExitCode(status string) int {
	switch status {
	case AgentSubmitted:
		return 0
	case AgentExhausted:
		return 1
	default:
		return 2
	}
}

// AgentIsolation is the observation's isolation_backend of an agent case: the harness and the runtime the driver claims.
func AgentIsolation(s *AgentSandbox) string {
	rt := "unspecified"
	if s != nil && s.Runtime != "" {
		rt = s.Runtime
	}
	return "adp-harness:" + rt
}

// AgentToolCalls maps the tool calls the driver reports to the tool-call observation, applying the case's tool policy deterministically (allowlist and
// quota; the driver reports no arguments, so path prefixes cannot be applied). A call the harness reports as failed keeps the policy decision and
// carries the reason "failed in the agent harness".
func AgentToolCalls(r *AgentResult, pol *spec.ToolPolicy) []observe.ToolCall {
	calls := []observe.ToolCall{}
	argsDigest, _ := canon.DigestOf(nil)
	for i, t := range r.ToolCalls {
		tc := observe.ToolCall{Seq: i + 1, Tool: t.Tool, ArgsDigest: argsDigest, Decision: "allowed"}
		switch {
		case pol == nil || !contains(pol.Allow, t.Tool):
			tc.Decision, tc.Reason = "denied", "tool not in the case allowlist"
		case pol.MaxCalls > 0 && i+1 > pol.MaxCalls:
			tc.Decision, tc.Reason = "denied", "call quota exceeded"
		case !t.OK:
			tc.Reason = "failed in the agent harness"
		}
		calls = append(calls, tc)
	}
	return calls
}
