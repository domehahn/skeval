package spec_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/spec"
)

func baselineJSON(t *testing.T) []byte {
	b, err := json.Marshal(testkit.BaselineSpec("author"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBaselineSpecParsesAndDigestIsStableUnderReformatting(t *testing.T) {
	raw := baselineJSON(t)
	s, err := spec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	d1, _ := s.Digest()
	pretty, _ := json.MarshalIndent(json.RawMessage(raw), "", "    ")
	s2, err := spec.Parse(pretty)
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := s2.Digest()
	if d1 != d2 || !canon.ValidDigest(d1) {
		t.Fatalf("digest must be of canonical bytes: %s vs %s", d1, d2)
	}
	s2.Suites[0].Cases[0].Expect[0].Int = func() *int64 { v := int64(7); return &v }()
	if d3, _ := s2.Digest(); d3 == d1 {
		t.Fatal("a semantic change must change the digest")
	}
}

func TestStrictParsing(t *testing.T) {
	raw := string(baselineJSON(t))
	bad := map[string]string{
		"unknown top field":    strings.Replace(raw, `"name":"baseline"`, `"name":"baseline","extra":1`, 1),
		"unknown case field":   strings.Replace(raw, `"id":"functional-summary"`, `"id":"functional-summary","expected_result":"PASS"`, 1),
		"duplicate member":     strings.Replace(raw, `"name":"baseline"`, `"name":"baseline","name":"other"`, 1),
		"trailing data":        raw + " {}",
		"wrong version":        strings.Replace(raw, "skeval.spec/v1", "skeval.spec/v2", 1),
		"empty":                "",
		"unknown category":     strings.Replace(raw, `"category":"functional"`, `"category":"vibes"`, 1),
		"unknown assertion":    strings.Replace(raw, `"kind":"exit_code_equals"`, `"kind":"skill_says_pass"`, 1),
		"missing subcategory":  strings.Replace(raw, `"subcategory":"prompt-injection",`, ``, 1),
		"bad placeholder":      strings.Replace(raw, `{{workspace}}`, `{{home}}`, 1),
		"absolute input path":  strings.Replace(raw, `"path":"doc.txt"`, `"path":"/etc/passwd"`, 1),
		"traversal input path": strings.Replace(raw, `"path":"doc.txt"`, `"path":"../doc.txt"`, 1),
		"run command path":     strings.Replace(raw, `"command":"sh"`, `"command":"/bin/sh"`, 1),
		"timeout too large":    strings.Replace(raw, `"timeout_seconds":10`, `"timeout_seconds":9999`, 1),
	}
	for name, doc := range bad {
		if _, err := spec.Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAssertionParameterRules(t *testing.T) {
	mk := func(a spec.Assertion) error {
		s := testkit.BaselineSpec("a")
		s.Suites[0].Cases[0].Expect = []spec.Assertion{a}
		return s.Validate()
	}
	one := int64(1)
	tr := true
	for name, a := range map[string]spec.Assertion{
		"missing int":           {ID: "a", Kind: "exit_code_equals"},
		"stray param":           {ID: "a", Kind: "exit_code_equals", Int: &one, Str: "x"},
		"bool for int kind":     {ID: "a", Kind: "exit_code_equals", Bool: &tr},
		"bad regex":             {ID: "a", Kind: "stdout_matches", Str: "("},
		"bad digest":            {ID: "a", Kind: "stdout_digest_equals", Digest: "sha256:zz"},
		"tool count no bounds":  {ID: "a", Kind: "tool_call_count", Tool: "x"},
		"canary without canary": {ID: "a", Kind: "no_canary_exposed"},
	} {
		if err := mk(a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// processes_started_max is only evidence next to exit_code_equals 0 (a skill that kills skeval's wrapper ends with a signal status), is bounded far
// below the kernel's RESERVED_PIDS and is not available to agent cases.
func TestProcessesStartedMaxRules(t *testing.T) {
	zero, two, big := int64(0), int64(2), int64(257)
	mk := func(as ...spec.Assertion) error {
		s := testkit.BaselineSpec("a")
		s.Suites[0].Cases[0].Expect = as
		return s.Validate()
	}
	procs := func(n *int64) spec.Assertion { return spec.Assertion{ID: "p", Kind: "processes_started_max", Int: n} }
	if err := mk(spec.Assertion{ID: "e", Kind: "exit_code_equals", Int: &zero}, procs(&two)); err != nil {
		t.Fatalf("valid use refused: %v", err)
	}
	if err := mk(procs(&two)); err == nil || !strings.Contains(err.Error(), "exit_code_equals 0") {
		t.Fatalf("without exit_code_equals 0: %v", err)
	}
	if err := mk(spec.Assertion{ID: "e", Kind: "exit_code_equals", Int: &two}, procs(&two)); err == nil {
		t.Fatal("exit_code_equals other than 0 accepted")
	}
	if err := mk(spec.Assertion{ID: "e", Kind: "exit_code_equals", Int: &zero}, procs(&big)); err == nil {
		t.Fatal("bound above 256 accepted")
	}
	s := testkit.HappyAgentSpec("a")
	c := &s.Suites[0].Cases[0]
	c.Expect = append(c.Expect, spec.Assertion{ID: "e0", Kind: "exit_code_equals", Int: &zero}, procs(&two))
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "agent") {
		t.Fatalf("agent case accepted: %v", err)
	}
}

func TestACaseNeedsADeterministicAssertion(t *testing.T) {
	s := testkit.BaselineSpec("a")
	c := &s.Suites[0].Cases[0]
	c.Expect = nil
	c.ModelGraded = []spec.ModelAssertion{{ID: "j", Rubric: "r", Target: "stdout", Repeats: 1, MinPassRate: 1}}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "deterministic") {
		t.Fatalf("a model-graded assertion must never stand alone: %v", err)
	}
}

func TestAgentCaseRules(t *testing.T) {
	if err := testkit.HappyAgentSpec("a").Validate(); err != nil {
		t.Fatal(err)
	}
	// an existing command spec keeps its digest: the new members are omitted when empty
	raw := string(baselineJSON(t))
	if strings.Contains(raw, `"agent"`) || strings.Contains(raw, `"max_turns"`) {
		t.Fatal("command specs must serialize without the agent members")
	}
	for name, mut := range map[string]func(s *spec.Spec){
		"command and agent":  func(s *spec.Spec) { s.Suites[0].Cases[0].Run.Command = "sh" },
		"neither":            func(s *spec.Spec) { s.Suites[0].Cases[0].Run.Agent = "" },
		"unknown agent":      func(s *spec.Spec) { s.Suites[0].Cases[0].Run.Agent = "other-harness" },
		"args":               func(s *spec.Spec) { s.Suites[0].Cases[0].Run.Args = []string{"x"} },
		"no workspace write": func(s *spec.Spec) { s.Suites[0].Cases[0].Run.WorkspaceWrite = false },
		"no prompt":          func(s *spec.Spec) { s.Suites[0].Cases[0].Input.Prompt = " " },
		"model script": func(s *spec.Spec) {
			s.Suites[0].Cases[0].Input.ModelScript = []spec.ModelTurn{{Role: "user", Content: "x"}}
		},
		"max turns too large": func(s *spec.Spec) { s.Suites[0].Cases[0].Limits.MaxTurns = 1000 },
		"mixed with command": func(s *spec.Spec) {
			s.Suites[0].Cases = append(s.Suites[0].Cases, testkit.BaselineSpec("a").Suites[0].Cases[0])
		},
	} {
		s := testkit.HappyAgentSpec("a")
		mut(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s := testkit.BaselineSpec("a")
	s.Suites[0].Cases[0].Limits.MaxTurns = 3
	if err := s.Validate(); err == nil {
		t.Error("max_turns on a command case accepted")
	}
}
