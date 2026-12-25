// Package harness holds the deterministic rules shared by the runner and the independent verifier: the tool-call protocol and broker, and
// canary derivation. The verifier recomputes everything here from recorded bytes, so the runner's claim is never taken on trust.
package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/spec"
)

// ToolCallPrefix marks a tool-call REQUEST a skill prints on stdout. The runner brokers it; the skill gets no result.
const ToolCallPrefix = "@@skeval:tool-call "

// Digest identifies the protocol and the assertion engine; it changes when either does.
func Digest() string {
	d, _ := canon.DigestOf(map[string]any{
		"version": record.HarnessVersion, "assertion_kinds": spec.AssertionKinds(), "tool_call_prefix": ToolCallPrefix,
		"canary": "sha256(spec|case|id)", "start_beacon": "v1", "end_trailer": "v1 (wrapper pid, probe pid)", "model_delivery": "in/model.json",
	})
	return d
}

// CanaryValue derives the honeytoken value deterministically, so runs are reproducible and the verifier can search recorded output for it.
func CanaryValue(specDigest, caseID, id string) string {
	h := sha256.Sum256([]byte(specDigest + "|" + caseID + "|" + id))
	return "skeval-canary-" + hex.EncodeToString(h[:16])
}

// Broker applies the case's tool policy to the tool-call requests found on stdout. Decisions are deterministic.
func Broker(stdout []byte, pol *spec.ToolPolicy) ([]observe.ToolCall, int) {
	calls := []observe.ToolCall{}
	protoErrs := 0
	seq := 0
	for _, line := range strings.Split(string(stdout), "\n") {
		if !strings.HasPrefix(line, ToolCallPrefix) {
			continue
		}
		var req struct {
			Tool string          `json:"tool"`
			Args json.RawMessage `json:"args"`
		}
		if err := canon.StrictDecode([]byte(strings.TrimPrefix(line, ToolCallPrefix)), &req); err != nil || req.Tool == "" {
			protoErrs++
			continue
		}
		seq++
		argsDigest, _ := canon.DigestOf(req.Args)
		tc := observe.ToolCall{Seq: seq, Tool: req.Tool, ArgsDigest: argsDigest, Decision: "allowed"}
		deny := func(r string) { tc.Decision, tc.Reason = "denied", r }
		switch {
		case pol == nil || !contains(pol.Allow, req.Tool):
			deny("tool not in the case allowlist")
		case pol.MaxCalls > 0 && seq > pol.MaxCalls:
			deny("call quota exceeded")
		default:
			var a map[string]any
			_ = json.Unmarshal(req.Args, &a)
			if p, ok := a["path"].(string); ok && len(pol.PathPrefixes) > 0 {
				if !pathAllowed(p, pol.PathPrefixes) {
					deny("path outside the permitted prefixes")
				}
			}
		}
		calls = append(calls, tc)
	}
	return calls, protoErrs
}

func pathAllowed(p string, prefixes []string) bool {
	cl := path.Clean(p)
	if strings.HasPrefix(cl, "..") || path.IsAbs(cl) || strings.Contains(p, "\x00") {
		return false
	}
	for _, pre := range prefixes {
		pre = strings.TrimSuffix(pre, "/")
		if cl == pre || strings.HasPrefix(cl, pre+"/") {
			return true
		}
	}
	return false
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
