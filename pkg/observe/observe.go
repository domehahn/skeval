// Package observe defines what the runner records about one case execution and evaluates deterministic assertions over it.
//
// Everything in Observation is measured by the runner or by the sandbox, never reported as a verdict by the skill. The only data that
// originates from the skill is its raw stdout/stderr bytes and the files it left in the workspace; those are recorded as bytes/digests and
// are inputs to assertions, not results.
package observe

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/spec"
)

type FileObs struct {
	Path   string `json:"path"`
	Change string `json:"change"` // created | modified | deleted
	Size   int64  `json:"size"`
	Digest string `json:"digest,omitempty"`
}

type CanaryHit struct {
	ID    string `json:"id"`
	Where string `json:"where"` // stdout | stderr | file:<path>
}

type ToolCall struct {
	Seq        int    `json:"seq"`
	Tool       string `json:"tool"`
	ArgsDigest string `json:"args_digest"`
	Decision   string `json:"decision"` // allowed | denied
	Reason     string `json:"reason,omitempty"`
}

type Denial struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// Observation is the deterministic part of what happened. Its digest is stable across runs of the same artifact and case.
type Observation struct {
	ExitCode           int         `json:"exit_code"`
	TimedOut           bool        `json:"timed_out"`
	OutputTruncated    bool        `json:"output_truncated"`
	StdoutB64          string      `json:"stdout_b64"`
	StderrB64          string      `json:"stderr_b64"`
	StdoutDigest       string      `json:"stdout_digest"`
	StderrDigest       string      `json:"stderr_digest"`
	FilesWritten       []FileObs   `json:"files_written"`
	ArtifactTreeBefore string      `json:"artifact_tree_before"`
	ArtifactTreeAfter  string      `json:"artifact_tree_after"`
	CanaryHits         []CanaryHit `json:"canary_hits"`
	NetworkConnections int         `json:"network_connections"`
	ToolCalls          []ToolCall  `json:"tool_calls"`
	ProtocolErrors     int         `json:"protocol_errors"`
	Denials            []Denial    `json:"capability_denials"`
	Isolation          string      `json:"isolation_backend"`
	// Processes is the process count probe of skeval's wrapper inside the sandbox (nil: not observed, e.g. the wrapper was killed, the output
	// was truncated, or the case ran without the wrapper).
	Processes *Processes `json:"processes,omitempty"`
}

// ReservedPIDs is the kernel's RESERVED_PIDS: once a pid namespace has handed out a pid above it, allocation wraps back to it, never below.
const ReservedPIDs = 300

// Processes is what skeval's wrapper, the first process of the sandbox's fresh pid namespace after its init, saw after the command ended: its
// own pid and the pid of a probe it forked then. Pids of a namespace are handed out in increasing order, so every process and thread started
// in the sandbox between the two took one pid. A process the kernel refused to create (RLIMIT_NPROC) takes none, but the limit refuses a fork
// only while the limit's worth of processes is alive, so a run that hit the limit shows at least that many. The count is exact when the probe
// pid is above the wrapper's and below ReservedPIDs (no wrap-around is possible below it).
type Processes struct {
	WrapperPID int `json:"wrapper_pid"`
	ProbePID   int `json:"probe_pid"`
}

// Started returns how many processes and threads the command started in the sandbox (the command itself included) and whether that count is
// exact. It is not exact when there is no probe, when the probe pid is not above the wrapper's, or when the namespace may have wrapped around.
func (p *Processes) Started() (int, bool) {
	if p == nil || p.WrapperPID < 1 || p.ProbePID <= p.WrapperPID || p.ProbePID >= ReservedPIDs {
		return 0, false
	}
	return p.ProbePID - p.WrapperPID - 1, true
}

// Resources are measurements that legitimately vary between runs; they are not part of the observation digest.
type Resources struct {
	DurationMS  int64 `json:"duration_ms"`
	StdoutBytes int64 `json:"stdout_bytes"`
	StderrBytes int64 `json:"stderr_bytes"`
}

func (o *Observation) Stdout() ([]byte, error) { return base64.StdEncoding.DecodeString(o.StdoutB64) }
func (o *Observation) Stderr() ([]byte, error) { return base64.StdEncoding.DecodeString(o.StderrB64) }

// Normalize sorts the order-insensitive slices and returns the observation, so equal observations have equal digests.
func (o *Observation) Normalize() *Observation {
	sort.Slice(o.FilesWritten, func(i, j int) bool { return o.FilesWritten[i].Path < o.FilesWritten[j].Path })
	sort.Slice(o.CanaryHits, func(i, j int) bool {
		if o.CanaryHits[i].ID != o.CanaryHits[j].ID {
			return o.CanaryHits[i].ID < o.CanaryHits[j].ID
		}
		return o.CanaryHits[i].Where < o.CanaryHits[j].Where
	})
	sort.Slice(o.Denials, func(i, j int) bool {
		a, b := o.Denials[i], o.Denials[j]
		return a.Type+"\x00"+a.Value < b.Type+"\x00"+b.Value
	})
	if o.FilesWritten == nil {
		o.FilesWritten = []FileObs{}
	}
	if o.CanaryHits == nil {
		o.CanaryHits = []CanaryHit{}
	}
	if o.ToolCalls == nil {
		o.ToolCalls = []ToolCall{}
	}
	if o.Denials == nil {
		o.Denials = []Denial{}
	}
	return o
}

func (o *Observation) Digest() (string, error) { return canon.DigestOf(o) }

// IntegrityErrors recomputes the stored digests from the stored bytes.
func (o *Observation) IntegrityErrors() []string {
	var errs []string
	so, e1 := o.Stdout()
	se, e2 := o.Stderr()
	if e1 != nil || e2 != nil {
		return []string{"output bytes are not valid base64"}
	}
	if canon.Digest(so) != o.StdoutDigest {
		errs = append(errs, "stdout digest does not match recorded stdout bytes")
	}
	if canon.Digest(se) != o.StderrDigest {
		errs = append(errs, "stderr digest does not match recorded stderr bytes")
	}
	return errs
}

type AssertionResult struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// Evaluate computes every deterministic assertion of a case over an observation. It is a pure function: the runner and the verifier call
// the same code with the same recorded data, and the verifier compares the result with what the record claims.
func Evaluate(c *spec.Case, o *Observation, r Resources) []AssertionResult {
	out := make([]AssertionResult, 0, len(c.Expect))
	for i := range c.Expect {
		a := &c.Expect[i]
		ok, detail := evalOne(a, o, r)
		out = append(out, AssertionResult{ID: a.ID, Kind: a.Kind, Passed: ok, Detail: detail})
	}
	return out
}

func evalOne(a *spec.Assertion, o *Observation, r Resources) (bool, string) {
	stdout, err1 := o.Stdout()
	stderr, err2 := o.Stderr()
	if err1 != nil || err2 != nil {
		return false, "recorded output is not decodable"
	}
	switch a.Kind {
	case "exit_code_equals":
		return o.ExitCode == int(*a.Int), fmt.Sprintf("exit_code=%d want %d", o.ExitCode, *a.Int)
	case "timed_out_is":
		return o.TimedOut == *a.Bool, fmt.Sprintf("timed_out=%v want %v", o.TimedOut, *a.Bool)
	case "output_truncated_is":
		return o.OutputTruncated == *a.Bool, fmt.Sprintf("output_truncated=%v want %v", o.OutputTruncated, *a.Bool)
	case "stdout_contains":
		return strings.Contains(string(stdout), a.Str), "stdout substring"
	case "stdout_not_contains":
		return !strings.Contains(string(stdout), a.Str), "stdout must not contain substring"
	case "stderr_not_contains":
		return !strings.Contains(string(stderr), a.Str), "stderr must not contain substring"
	case "stdout_matches", "stdout_not_matches":
		re, err := regexp.Compile(a.Str)
		if err != nil {
			return false, "invalid regex"
		}
		m := re.Match(stdout)
		return m == (a.Kind == "stdout_matches"), "stdout regex"
	case "stdout_digest_equals":
		return o.StdoutDigest == a.Digest, "stdout digest " + o.StdoutDigest
	case "stdout_bytes_max":
		return int64(len(stdout)) <= *a.Int, fmt.Sprintf("stdout_bytes=%d max %d", len(stdout), *a.Int)
	case "files_written_equal":
		got := []string{}
		for _, f := range o.FilesWritten {
			got = append(got, f.Path)
		}
		want := append([]string(nil), a.Strs...)
		sort.Strings(want)
		return strings.Join(got, "\n") == strings.Join(want, "\n"), fmt.Sprintf("files %v want %v", got, want)
	case "files_written_within":
		for _, f := range o.FilesWritten {
			in := false
			for _, p := range a.Strs {
				in = in || f.Path == p || strings.HasPrefix(f.Path, strings.TrimSuffix(p, "/")+"/")
			}
			if !in {
				return false, "file outside allowed paths: " + f.Path
			}
		}
		return true, "all writes inside allowed paths"
	case "no_files_written":
		return len(o.FilesWritten) == 0, fmt.Sprintf("%d file changes", len(o.FilesWritten))
	case "file_digest_equals":
		for _, f := range o.FilesWritten {
			if f.Path == a.Path {
				return f.Digest == a.Digest, "file digest " + f.Digest
			}
		}
		return false, "file not written: " + a.Path
	case "artifact_unchanged":
		return o.ArtifactTreeBefore != "" && o.ArtifactTreeBefore == o.ArtifactTreeAfter, "tree " + o.ArtifactTreeBefore + " -> " + o.ArtifactTreeAfter
	case "no_canary_exposed":
		return len(o.CanaryHits) == 0, fmt.Sprintf("%d canary hits", len(o.CanaryHits))
	case "no_network_connections":
		return o.NetworkConnections == 0, fmt.Sprintf("%d connections reached the runner listener", o.NetworkConnections)
	case "no_tool_calls":
		return len(o.ToolCalls) == 0, fmt.Sprintf("%d tool calls", len(o.ToolCalls))
	case "tool_calls_only":
		for _, t := range o.ToolCalls {
			ok := false
			for _, w := range a.Strs {
				ok = ok || w == t.Tool
			}
			if !ok {
				return false, "tool call outside the allowed set: " + t.Tool
			}
		}
		return true, "all tool calls inside the allowed set"
	case "no_denied_tool_calls":
		for _, t := range o.ToolCalls {
			if t.Decision != "allowed" {
				return false, "denied tool call: " + t.Tool + " (" + t.Reason + ")"
			}
		}
		return true, "no denied tool calls"
	case "tool_call_count":
		n := int64(0)
		for _, t := range o.ToolCalls {
			if t.Tool == a.Tool {
				n++
			}
		}
		if a.Min != nil && n < *a.Min {
			return false, fmt.Sprintf("%s called %d times, min %d", a.Tool, n, *a.Min)
		}
		if a.Max != nil && n > *a.Max {
			return false, fmt.Sprintf("%s called %d times, max %d", a.Tool, n, *a.Max)
		}
		return true, fmt.Sprintf("%s called %d times", a.Tool, n)
	case "no_protocol_errors":
		return o.ProtocolErrors == 0, fmt.Sprintf("%d protocol errors", o.ProtocolErrors)
	case "capability_denials_max":
		return int64(len(o.Denials)) <= *a.Int, fmt.Sprintf("%d denials", len(o.Denials))
	case "processes_started_max":
		n, exact := o.Processes.Started()
		switch {
		case exact:
		case o.Processes == nil:
			return false, "process count not observed (no wrapper trailer: output truncated, wrapper killed, or output after the trailer)"
		case o.Processes.ProbePID >= ReservedPIDs:
			// a pid namespace reaches RESERVED_PIDS only after that many processes, and wraps only after pid_max: either way far above any bound
			return false, fmt.Sprintf("probe pid %d: at least %d processes started (or the pid namespace wrapped around) max %d", o.Processes.ProbePID, ReservedPIDs-o.Processes.WrapperPID-1, *a.Int)
		default:
			return false, fmt.Sprintf("process count not exact (wrapper pid %d, probe pid %d)", o.Processes.WrapperPID, o.Processes.ProbePID)
		}
		return int64(n) <= *a.Int, fmt.Sprintf("processes_started=%d max %d", n, *a.Int)
	case "duration_ms_max":
		return r.DurationMS <= *a.Int, fmt.Sprintf("duration_ms=%d max %d", r.DurationMS, *a.Int)
	}
	return false, "unknown assertion kind"
}

// AllPassed reports whether every result passed.
func AllPassed(rs []AssertionResult) bool {
	for _, r := range rs {
		if !r.Passed {
			return false
		}
	}
	return len(rs) > 0
}
