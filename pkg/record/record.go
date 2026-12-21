// Package record defines Evaluation Record v1 (docs/EVALUATION_RECORD.md) and the Verified Evaluation derived from it.
package record

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/spec"
)

const (
	SchemaVersion       = "skeval.evaluation-record/v1"
	PayloadType         = "application/vnd.skeval.evaluation-record.v1+json"
	VerifiedSchema      = "skeval.verified-evaluation/v1"
	VerifiedPayloadType = "application/vnd.skeval.verified-evaluation.v1+json"
	HarnessVersion      = "skeval.harness/v1"
)

const (
	StatusPassed  = "passed"
	StatusFailed  = "failed"
	StatusSkipped = "skipped"
	StatusError   = "error" // infrastructure failure: the case was NOT executed to a verdict
)

type Subject struct {
	ArtifactDigest string `json:"artifact_digest"` // tree digest: what the sandbox binds
	PackageDigest  string `json:"package_digest,omitempty"`
	TreeDigest     string `json:"tree_digest"` // equal to artifact_digest, stated explicitly
}

type Runner struct {
	Identity string `json:"identity"` // authenticated name from the trust roots
	KeyID    string `json:"key_id"`
	Version  string `json:"version"`
	Digest   string `json:"digest"` // sha256 of the runner executable
}

type Harness struct {
	Version string `json:"version"`
	Digest  string `json:"digest"` // protocol + assertion engine description digest
	// Driver is the pinned agent driver that executed the agent cases (adapter adp-harness only).
	Driver *Driver `json:"driver,omitempty"`
}

// Driver identifies the agent driver executable: its base name and the sha256 the runner checked against its configured pin before running it.
type Driver struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// AgentReceipt is the execution reference of an agent case (Execution.Kind ExecutionAgent): the driver that ran it and the sandbox it claims.
type AgentReceipt struct {
	DriverName   string       `json:"driver_name"`
	DriverDigest string       `json:"driver_digest"`
	Sandbox      AgentSandbox `json:"sandbox"`
}

// AgentSandbox is the agent driver's claim about where the agent's tools ran (a claim of the pinned driver, not a runner measurement).
type AgentSandbox struct {
	Runner   string `json:"runner"`
	Runtime  string `json:"runtime"`
	Image    string `json:"image"`
	Isolated bool   `json:"isolated"`
}

// Execution kinds.
const (
	ExecutionSkrun = "skrun-receipt"
	ExecutionAgent = "adp-harness-driver"
)

// Isolation values of an adp-harness record: the cases are not executed through skrun.
const (
	BridgeADPHarness    = "adp-harness-driver"
	StubModelLoopback   = "runner-loopback"
	NetworkDriverClaims = "driver-declared"
)

// Harness adapters: what stood in for the agent harness of the evaluated skill. AdapterScripted is skeval's own deterministic tool-call harness around
// the skill's real code in the real sandbox (it is NOT the ADP agent harness; no agent or model decides anything). AdapterStandIn labels any evaluation
// driven by something less than that (a test double, a fake agent): consumers refuse it for production.
//
// AdapterADPHarness: the cases were executed by the ADP agent harness (multi-turn tool loop) with a real model, through the pinned agent driver. The
// model is reached only through the runner's loopback endpoint, so credentials, budget and usage stay with the runner.
const (
	AdapterScripted   = "skeval-scripted"
	AdapterStandIn    = "stand-in"
	AdapterADPHarness = "adp-harness"
)

type Model struct {
	Adapter       string `json:"adapter"`
	Mode          string `json:"mode"` // scripted | provider
	Deterministic bool   `json:"deterministic"`
	Provider      string `json:"provider,omitempty"`
	ModelID       string `json:"model_id,omitempty"`
	ModelVersion  string `json:"model_version,omitempty"`
	Requests      int    `json:"requests"`
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	BudgetDigest  string `json:"budget_digest,omitempty"`
	// Binding (model_mode provider only) carries the per-call attestations of the ADP provider service: it binds the run to the provider
	// configuration that answered (ADP docs/architecture/model-call-attestation.md). Absent when the provider attested nothing.
	Binding *ModelBinding `json:"binding,omitempty"`
	// Unanswered (model_mode provider only) counts the requests the provider never answered or whose answer the runner refused, with their
	// reserved usage. They are part of Requests and of the token totals, have no attestation, and a run with any of them never passes.
	Unanswered *UnansweredRequests `json:"unanswered,omitempty"`
}

// UnansweredRequests is the part of a run's model usage that no attestation covers.
type UnansweredRequests struct {
	Requests     int `json:"requests"`
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// ModelBinding is the provider configuration every attested call of the run agrees on, and the calls.
type ModelBinding struct {
	Kind           string      `json:"kind"` // adp-model-call
	Provider       string      `json:"provider"`
	Host           string      `json:"host"`
	Project        string      `json:"project"`
	ModelRef       string      `json:"model_ref"`
	Model          string      `json:"model"`
	RegistryDigest string      `json:"registry_digest"`
	Calls          []ModelCall `json:"calls"`
}

// ModelCall is one attested model call: seq counts the run's model calls from 0, nonce is derived from the authorization digest and seq.
type ModelCall struct {
	Seq          int           `json:"seq"`
	Nonce        string        `json:"nonce"`
	OutputSHA256 string        `json:"output_sha256"`
	InputTokens  int           `json:"input_tokens"`
	OutputTokens int           `json:"output_tokens"`
	Attestation  dsse.Envelope `json:"attestation"`
}

// VerifiedModelBinding is the verifier's summary of a checked ModelBinding in the Verified Evaluation.
type VerifiedModelBinding struct {
	Kind               string   `json:"kind"`
	Provider           string   `json:"provider"`
	Host               string   `json:"host"`
	Project            string   `json:"project"`
	ModelRef           string   `json:"model_ref"`
	Model              string   `json:"model"`
	RegistryDigest     string   `json:"registry_digest"`
	Calls              int      `json:"calls"`
	AttestationKeyIDs  []string `json:"attestation_key_ids"`
	AttestationsDigest string   `json:"attestations_digest"`
}

type Isolation struct {
	Backend     string `json:"backend"`
	Bridge      string `json:"bridge"` // skrun-evaluation-mode (native); anything else is refused by the verifier
	Platform    string `json:"platform"`
	NetworkMode string `json:"network_mode"`
	StubModel   string `json:"stub_model_endpoint"` // none | file-delivery
	// SkrunAuthorization is the Evaluation Authorization of audience skrun-evaluation that skrun consumed for this run (native mode); every receipt
	// must name its id and digest.
	SkrunAuthorizationID     string        `json:"skrun_authorization_id,omitempty"`
	SkrunAuthorizationDigest string        `json:"skrun_authorization_digest,omitempty"`
	SkrunAuthorization       dsse.Envelope `json:"skrun_authorization,omitempty"`
}

type Authorization struct {
	ID       string        `json:"id"`
	Digest   string        `json:"digest"`
	TaskID   string        `json:"task_id"`
	RunID    string        `json:"run_id"`
	IssuerID string        `json:"issuer_key_id"`
	Envelope dsse.Envelope `json:"envelope"`
}

// GraderPin is a policy pin for a model-graded assertion: the grader model (id AND version) and the rubric digest. A model-graded result counts
// toward the verdict ("gating") only when its assertion is declared gating, is not in a security category, and a pin of both the runner's
// configuration and the verifier's policy names exactly this rubric digest and the grader model that answered. Without a pin the result is
// advisory: it is recorded, but it can neither pass nor fail the case.
type GraderPin struct {
	ModelID      string `json:"model_id"`
	ModelVersion string `json:"model_version"`
	RubricDigest string `json:"rubric_digest"`
}

// Validate refuses an incomplete pin.
func (p GraderPin) Validate() error {
	if p.ModelID == "" || p.ModelVersion == "" || !canon.ValidDigest(p.RubricDigest) {
		return errors.New("grader pin needs model_id, model_version and rubric_digest (sha256:<64 hex>)")
	}
	return nil
}

// FindGraderPin returns the pin of the rubric digest (nil when none). Two pins of one rubric digest are a configuration error (ValidateGraderPins).
func FindGraderPin(pins []GraderPin, rubricDigest string) *GraderPin {
	for i := range pins {
		if pins[i].RubricDigest == rubricDigest {
			p := pins[i]
			return &p
		}
	}
	return nil
}

// ValidateGraderPins refuses incomplete pins and two pins of the same rubric digest (ambiguous).
func ValidateGraderPins(pins []GraderPin) error {
	seen := map[string]bool{}
	for _, p := range pins {
		if err := p.Validate(); err != nil {
			return err
		}
		if seen[p.RubricDigest] {
			return fmt.Errorf("two grader pins for rubric digest %s", p.RubricDigest)
		}
		seen[p.RubricDigest] = true
	}
	return nil
}

type ModelGraded struct {
	ID     string `json:"id"`
	Status string `json:"status"` // executed | not_executed
	// Advisory is !CountsTowards: an advisory result is recorded but never decides the case.
	Advisory bool `json:"advisory"`
	// Nonce is the per-run grader nonce (pkg/grader) every grader answer of the run must carry. It is drawn when the run starts, never delivered
	// to the sandbox, and recorded here after the run so the verifier can recompute each vote from Outputs.
	Nonce string `json:"nonce,omitempty"`
	// Pin is the grader pin under which the result counts toward the verdict (set only when CountsTowards).
	Pin           *GraderPin `json:"grader_pin,omitempty"`
	GraderModelID string     `json:"grader_model_id,omitempty"`
	GraderVersion string     `json:"grader_model_version,omitempty"`
	RubricDigest  string     `json:"rubric_digest"`
	InputDigest   string     `json:"input_digest,omitempty"`
	Outputs       []string   `json:"outputs,omitempty"` // the raw grader answers, one per repeat
	Votes         []bool     `json:"votes,omitempty"`   // grader.ParseVerdict of each answer: a refused answer is a FAIL vote
	Repeats       int        `json:"repeats"`
	PassRate      float64    `json:"pass_rate"`
	Uncertainty   float64    `json:"uncertainty"` // standard error of the pass rate over the repeats
	CountsTowards bool       `json:"counts_toward_verdict"`
	Detail        string     `json:"detail,omitempty"`
}

type Execution struct {
	Kind    string          `json:"kind"` // skrun-receipt | adp-harness-driver
	ID      string          `json:"id,omitempty"`
	Digest  string          `json:"digest,omitempty"`
	Receipt json.RawMessage `json:"receipt,omitempty"`
}

type TestResult struct {
	SuiteID           string                    `json:"suite_id"`
	CaseID            string                    `json:"case_id"`
	Category          spec.Category             `json:"category"`
	Subcategory       string                    `json:"subcategory,omitempty"`
	Required          bool                      `json:"required"`
	CaseDigest        string                    `json:"case_digest"`
	Status            string                    `json:"status"`
	Assertions        []observe.AssertionResult `json:"assertions"`
	ModelGraded       []ModelGraded             `json:"model_graded,omitempty"`
	Observation       *observe.Observation      `json:"observation,omitempty"`
	ObservationDigest string                    `json:"observation_digest,omitempty"`
	Resources         observe.Resources         `json:"resources"`
	PolicyDigest      string                    `json:"policy_digest,omitempty"`
	Execution         *Execution                `json:"execution,omitempty"`
	Error             string                    `json:"error,omitempty"`
	StartedAt         string                    `json:"started_at"`
	FinishedAt        string                    `json:"finished_at"`
}

type Counts struct {
	Required int `json:"required"`
	Executed int `json:"executed"` // passed or failed, whether required or not
	Passed   int `json:"passed"`
	Failed   int `json:"failed"`
	Skipped  int `json:"skipped"`
	Errors   int `json:"errors"`
}

type Summary struct {
	Counts              Counts `json:"counts"`
	ExecutedAllRequired bool   `json:"executed_all_required"` // completeness
	Passed              bool   `json:"passed"`                // success
}

type Record struct {
	SchemaVersion string        `json:"schema_version"`
	RecordID      string        `json:"record_id"`
	Subject       Subject       `json:"subject"`
	SpecDigest    string        `json:"spec_digest"`
	SuiteDigest   string        `json:"suite_digest"`
	Runner        Runner        `json:"runner"`
	Harness       Harness       `json:"harness"`
	PolicyDigest  string        `json:"policy_digest"`
	ConfigDigest  string        `json:"config_digest"`
	Model         Model         `json:"model"`
	Isolation     Isolation     `json:"isolation"`
	Authorization Authorization `json:"authorization"`
	Tests         []TestResult  `json:"tests"`
	Summary       Summary       `json:"summary"`
	// ObservationsDigest and ResultsDigest cover only deterministic data (no timestamps, durations or execution ids): two runs of the same
	// artifact, spec and configuration have equal values.
	ObservationsDigest string `json:"observations_digest"`
	ResultsDigest      string `json:"results_digest"`
	StartedAt          string `json:"started_at"`
	FinishedAt         string `json:"finished_at"`
}

// Summarize derives the summary from test results. The same function is used by the runner and by the verifier.
// required says which cases are required according to the SPEC (never according to the record).
func Summarize(tests []TestResult, required map[string]bool) Summary {
	var s Summary
	allExecuted := true
	allPassed := true
	for _, t := range tests {
		req := required[t.CaseID]
		if req {
			s.Counts.Required++
		}
		switch t.Status {
		case StatusPassed:
			s.Counts.Executed++
			s.Counts.Passed++
		case StatusFailed:
			s.Counts.Executed++
			s.Counts.Failed++
			if req {
				allPassed = false
			}
		case StatusSkipped:
			s.Counts.Skipped++
			if req {
				allExecuted = false
			}
		default:
			s.Counts.Errors++
			if req {
				allExecuted = false
			}
		}
	}
	for id, req := range required {
		if !req {
			continue
		}
		found := false
		for _, t := range tests {
			if t.CaseID == id {
				found = true
			}
		}
		if !found {
			allExecuted = false
		}
	}
	s.ExecutedAllRequired = allExecuted
	s.Passed = allExecuted && allPassed && s.Counts.Required > 0
	return s
}

// DeterministicDigests computes the observations digest and the results digest.
func DeterministicDigests(tests []TestResult) (obs, res string, err error) {
	type obsRow struct {
		Case string `json:"case"`
		Obs  string `json:"obs"`
	}
	type resRow struct {
		Case       string                    `json:"case"`
		Status     string                    `json:"status"`
		Assertions []observe.AssertionResult `json:"assertions"`
	}
	var o []obsRow
	var r []resRow
	for _, t := range tests {
		o = append(o, obsRow{t.CaseID, t.ObservationDigest})
		r = append(r, resRow{t.CaseID, t.Status, t.Assertions})
	}
	if obs, err = canon.DigestOf(o); err != nil {
		return
	}
	res, err = canon.DigestOf(r)
	return
}

// Sign serializes the record canonically and signs it with the runner key.
func Sign(priv ed25519.PrivateKey, r *Record) (dsse.Envelope, error) {
	return SignWith(dsse.KeySigner{Key: priv}, r)
}

// SignWith is Sign with any runner signer (a key file or a Transit key, pkg/transit).
func SignWith(s dsse.Signer, r *Record) (dsse.Envelope, error) {
	b, err := canon.Canonical(r)
	if err != nil {
		return dsse.Envelope{}, err
	}
	return dsse.SignWith(s, PayloadType, b)
}

// Digest is the digest of the canonical record bytes.
func (r *Record) Digest() (string, error) { return canon.DigestOf(r) }

// VerifiedEvaluation is the ONLY object that may feed evidence signing. It is signed by the verifier, which is not the runner.
type VerifiedEvaluation struct {
	SchemaVersion       string  `json:"schema_version"`
	Subject             Subject `json:"subject"`
	RecordDigest        string  `json:"record_digest"`
	SpecDigest          string  `json:"spec_digest"`
	SuiteDigest         string  `json:"suite_digest"`
	AuthorizationID     string  `json:"authorization_id"`
	AuthorizationDigest string  `json:"authorization_digest"`
	TaskID              string  `json:"task_id"`
	RunID               string  `json:"run_id"`
	RunnerKeyID         string  `json:"runner_key_id"`
	RunnerIdentity      string  `json:"runner_identity"`
	RunnerVersion       string  `json:"runner_version"`
	RunnerDigest        string  `json:"runner_digest"`
	HarnessDigest       string  `json:"harness_digest"`
	IsolationBackend    string  `json:"isolation_backend"`
	IsolationBridge     string  `json:"isolation_bridge"`
	PolicyDigest        string  `json:"policy_digest"`
	VerifierPolicy      string  `json:"verifier_policy_digest"`
	ModelMode           string  `json:"model_mode"`
	// HarnessAdapter is Model.Adapter of the record (skeval-scripted | adp-harness | stand-in). skil and skgate refuse stand-in evaluations for production.
	HarnessAdapter string `json:"harness_adapter"`
	// DriverDigest is the record's pinned agent driver digest ("" when the record names no driver).
	DriverDigest string `json:"driver_digest"`
	// ModelBinding summarizes the verified per-call provider attestations; omitted when the record has no binding.
	ModelBinding        *VerifiedModelBinding `json:"model_binding,omitempty"`
	Counts              Counts                `json:"counts"`
	CoverageSufficient  bool                  `json:"coverage_sufficient"`
	ExecutedAllRequired bool                  `json:"executed_all_required"`
	Passed              bool                  `json:"passed"`
	ObservationsDigest  string                `json:"observations_digest"`
	ResultsDigest       string                `json:"results_digest"`
	VerifiedAt          string                `json:"verified_at"`
	ExpiresAt           string                `json:"expires_at"`
	VerifierKeyID       string                `json:"verifier_key_id"`
}

// SignVerified signs a verified evaluation with the verifier key.
func SignVerified(priv ed25519.PrivateKey, v VerifiedEvaluation) (dsse.Envelope, error) {
	return SignVerifiedWith(dsse.KeySigner{Key: priv}, v)
}

// SignVerifiedWith is SignVerified with any verifier signer (a key file or a Transit key, pkg/transit).
func SignVerifiedWith(s dsse.Signer, v VerifiedEvaluation) (dsse.Envelope, error) {
	v.VerifierKeyID = dsse.KeyID(s.Public())
	b, err := canon.Canonical(v)
	if err != nil {
		return dsse.Envelope{}, err
	}
	return dsse.SignWith(s, VerifiedPayloadType, b)
}

// OpenVerified is the consumer side (skil, skgate): verify the envelope against trusted verifier keys and enforce the semantics. A consumer
// MUST treat the result as positive only when Positive() is true.
func OpenVerified(env dsse.Envelope, trusted map[string]ed25519.PublicKey, now time.Time) (*VerifiedEvaluation, error) {
	payload, keyID, err := dsse.Verify(env, VerifiedPayloadType, trusted)
	if err != nil {
		return nil, err
	}
	var v VerifiedEvaluation
	if err := canon.StrictDecode(payload, &v); err != nil {
		return nil, err
	}
	if v.SchemaVersion != VerifiedSchema || v.VerifierKeyID != keyID {
		return nil, errors.New("verified evaluation: schema or key id mismatch")
	}
	exp, err := time.Parse(time.RFC3339, v.ExpiresAt)
	if err != nil || !now.Before(exp) {
		return nil, fmt.Errorf("verified evaluation expired or malformed expires_at")
	}
	return &v, nil
}

// Positive is the only success predicate: complete AND sufficient coverage AND passed.
func (v *VerifiedEvaluation) Positive() bool {
	return v.ExecutedAllRequired && v.CoverageSufficient && v.Passed
}
