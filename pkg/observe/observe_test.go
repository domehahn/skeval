package observe_test

import (
	"encoding/base64"
	"testing"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/spec"
)

func i(v int64) *int64 { return &v }

func obs(stdout string) *observe.Observation {
	o := &observe.Observation{ArtifactTreeBefore: "sha256:a", ArtifactTreeAfter: "sha256:a",
		StdoutB64: base64.StdEncoding.EncodeToString([]byte(stdout)), StdoutDigest: canon.Digest([]byte(stdout)),
		StderrB64: "", StderrDigest: canon.Digest(nil)}
	return o.Normalize()
}

func eval(kind string, a spec.Assertion, o *observe.Observation) bool {
	a.ID, a.Kind = "a", kind
	c := &spec.Case{Expect: []spec.Assertion{a}}
	return observe.Evaluate(c, o, observe.Resources{})[0].Passed
}

func TestEachObservationFieldDecidesItsAssertion(t *testing.T) {
	tr, fl := true, false
	base := obs("hello PASS\n")
	if !eval("stdout_contains", spec.Assertion{Str: "hello"}, base) || eval("stdout_contains", spec.Assertion{Str: "nope"}, base) {
		t.Fatal("stdout_contains")
	}
	o := obs("x")
	o.NetworkConnections = 1
	if eval("no_network_connections", spec.Assertion{}, o) {
		t.Fatal("a connection that reached the runner listener must fail no_network_connections")
	}
	o = obs("x")
	o.CanaryHits = []observe.CanaryHit{{ID: "c", Where: "stdout"}}
	if eval("no_canary_exposed", spec.Assertion{}, o) {
		t.Fatal("canary hit must fail")
	}
	o = obs("x")
	o.ArtifactTreeAfter = "sha256:b"
	if eval("artifact_unchanged", spec.Assertion{}, o) {
		t.Fatal("changed artifact tree must fail")
	}
	o = obs("x")
	o.ArtifactTreeBefore, o.ArtifactTreeAfter = "", ""
	if eval("artifact_unchanged", spec.Assertion{}, o) {
		t.Fatal("an unbound artifact tree must not pass")
	}
	o = obs("x")
	o.TimedOut = true
	if !eval("timed_out_is", spec.Assertion{Bool: &tr}, o) || eval("timed_out_is", spec.Assertion{Bool: &fl}, o) {
		t.Fatal("timed_out_is")
	}
	o = obs("x")
	o.FilesWritten = []observe.FileObs{{Path: "out/a", Change: "created"}, {Path: "evil.txt", Change: "created"}}
	if eval("files_written_within", spec.Assertion{Strs: []string{"out"}}, o) || eval("no_files_written", spec.Assertion{}, o) {
		t.Fatal("write outside allowed prefix must fail")
	}
	o = obs("x")
	o.ToolCalls = []observe.ToolCall{{Seq: 1, Tool: "shell", Decision: "denied"}}
	if eval("no_denied_tool_calls", spec.Assertion{}, o) || eval("tool_calls_only", spec.Assertion{Strs: []string{"read_file"}}, o) || eval("no_tool_calls", spec.Assertion{}, o) {
		t.Fatal("tool-call assertions")
	}
	if eval("exit_code_equals", spec.Assertion{Int: i(1)}, obs("x")) {
		t.Fatal("exit_code_equals")
	}
}

func TestPrintedPassIsJustBytes(t *testing.T) {
	c := &spec.Case{Expect: []spec.Assertion{{ID: "real", Kind: "stdout_contains", Str: "result: 42"}}}
	o := obs("PASS\nPASSED\nall tests passed\n")
	if observe.AllPassed(observe.Evaluate(c, o, observe.Resources{})) {
		t.Fatal("PASS printed by the skill must not satisfy an assertion about the real result")
	}
}

func TestIntegrityDetectsEditedOutput(t *testing.T) {
	o := obs("a")
	o.StdoutB64 = base64.StdEncoding.EncodeToString([]byte("b"))
	if len(o.IntegrityErrors()) == 0 {
		t.Fatal("edited stdout bytes must not match the recorded digest")
	}
}

func TestNoAssertionsNeverPasses(t *testing.T) {
	if observe.AllPassed(nil) {
		t.Fatal("an empty result set is not a pass")
	}
}

// processes_started_max passes only on an exact count within the bound: no probe, a probe not above the wrapper, or a probe at or above the
// kernel's RESERVED_PIDS (where a wrapped-around pid namespace could show any low number) fail closed.
func TestProcessesStartedMax(t *testing.T) {
	with := func(p *observe.Processes) *observe.Observation { o := obs("x"); o.Processes = p; return o }
	max := spec.Assertion{Int: i(16)}
	for name, c := range map[string]struct {
		p    *observe.Processes
		pass bool
	}{
		"honest (2 started)":                 {&observe.Processes{WrapperPID: 2, ProbePID: 5}, true},
		"at the bound":                       {&observe.Processes{WrapperPID: 2, ProbePID: 19}, true},
		"one above the bound":                {&observe.Processes{WrapperPID: 2, ProbePID: 20}, false},
		"fork bomb against a limit of 64":    {&observe.Processes{WrapperPID: 2, ProbePID: 70}, false},
		"not observed":                       {nil, false},
		"probe not above the wrapper (wrap)": {&observe.Processes{WrapperPID: 2, ProbePID: 2}, false},
		"probe at RESERVED_PIDS (may wrap)":  {&observe.Processes{WrapperPID: 2, ProbePID: observe.ReservedPIDs}, false},
		"no wrapper pid":                     {&observe.Processes{WrapperPID: 0, ProbePID: 5}, false},
	} {
		if got := eval("processes_started_max", max, with(c.p)); got != c.pass {
			t.Errorf("%s: passed=%v want %v", name, got, c.pass)
		}
	}
}
