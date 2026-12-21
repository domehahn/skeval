// Package modelio is the runner-side model interface. The skill never talks to a model or a network: in scripted mode the recorded transcript
// is delivered as a file; in provider mode THE RUNNER calls the provider (credentials stay with the runner) under an explicit hard budget and
// delivers the answer as a file. Provider mode is off unless an authorization grants it AND the operator configured a provider.
package modelio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/modelattest"
	"github.com/domehahn/skeval/pkg/record"
)

type Result struct {
	Output       string `json:"output"`
	ModelID      string `json:"model_id"`
	ModelVersion string `json:"model_version"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
	// Attestation is the ADP provider service's signed statement about this call (application/vnd.adp.model-call.v1+json), when it gave one.
	Attestation *dsse.Envelope `json:"attestation,omitempty"`
}

type Provider interface {
	Name() string
	Complete(ctx context.Context, prompt string, maxOutputTokens int) (Result, error)
}

type nonceKey struct{}

// WithNonce returns a context that makes a provider send nonce with the call (the runner's per-call nonce, see modelattest.Nonce).
func WithNonce(ctx context.Context, nonce string) context.Context {
	return context.WithValue(ctx, nonceKey{}, nonce)
}

// NonceFrom returns the nonce the caller set for this call ("" when none).
func NonceFrom(ctx context.Context) string {
	n, _ := ctx.Value(nonceKey{}).(string)
	return n
}

var ErrBudget = errors.New("model budget exhausted")

// ErrAttestation marks an answer the runner refuses because of its attestation (unparseable, wrong nonce, another output, mixed providers).
var ErrAttestation = errors.New("model call attestation refused")

// Budget enforces the hard cap granted by the authorization. The input estimate is conservative (every byte counts as a token) and is
// reserved BEFORE the call; unknown usage in a response is charged at the reserved worst case. An attested call is settled to the usage the
// provider attested.
type Budget struct {
	MaxRequests, MaxInputTokens, MaxOutputTokens int
	mu                                           sync.Mutex
	requests, in, out                            int
	// unanswered counts the reserved calls the provider never answered (an error, an outage, a refused attestation) and their reserved usage;
	// they stay charged to the budget, but no attestation can exist for them (record.Model.Unanswered).
	unanswered, unIn, unOut int
}

// reserve reserves one call and returns its sequence number (0-based over the budget's whole life) and the reserved input estimate.
func (b *Budget) reserve(prompt string, maxOut int) (int, int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	est := len(prompt)
	if b.MaxRequests <= 0 || b.requests+1 > b.MaxRequests || b.in+est > b.MaxInputTokens || b.out+maxOut > b.MaxOutputTokens {
		return 0, 0, ErrBudget
	}
	seq := b.requests
	b.requests++
	b.in += est
	b.out += maxOut
	return seq, est, nil
}

// settle replaces a call's reservation by its known usage.
func (b *Budget) settle(reservedIn, reservedOut, in, out int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.in += in - reservedIn
	b.out += out - reservedOut
}

// unanswer records that a reserved call got no answer the run accepted; its reservation stays charged.
func (b *Budget) unanswer(reservedIn, reservedOut int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unanswered++
	b.unIn += reservedIn
	b.unOut += reservedOut
}

// Unanswered returns the calls (and their reserved usage) that got no accepted answer.
func (b *Budget) Unanswered() (requests, in, out int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unanswered, b.unIn, b.unOut
}

func (b *Budget) Used() (requests, in, out int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.requests, b.in, b.out
}

// Metered wraps a provider with a Budget. Calls are serialized: the n-th call of the run gets sequence number n.
type Metered struct {
	P Provider
	B *Budget
	// ModelID/ModelVersion are what the provider reported for its (last) answer; a changing id/version is recorded as "mixed".
	ModelID, ModelVersion string
	// AuthorizationDigest, when set, makes every call carry the nonce derived from it and the call's sequence number, and every attested answer is
	// checked (payload parses, nonce, output_sha256, usage, same provider configuration as the earlier calls) and bound; a failing check refuses
	// the answer. A run either attests every answer or none.
	AuthorizationDigest string

	mu         sync.Mutex
	binding    *record.ModelBinding
	unattested bool
}

// DefaultMaxOutputTokens bounds a single call when the caller gives no cap.
const DefaultMaxOutputTokens = 1024

func (m *Metered) Name() string { return m.P.Name() }

func (m *Metered) Complete(ctx context.Context, prompt string, maxOut int) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.B == nil {
		return Result{}, ErrBudget
	}
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputTokens
	}
	if maxOut > m.B.MaxOutputTokens {
		maxOut = m.B.MaxOutputTokens
	}
	seq, est, err := m.B.reserve(prompt, maxOut)
	if err != nil {
		return Result{}, err
	}
	nonce := ""
	if m.AuthorizationDigest != "" {
		nonce = modelattest.Nonce(m.AuthorizationDigest, seq)
		ctx = WithNonce(ctx, nonce)
	}
	r, err := m.P.Complete(ctx, prompt, maxOut)
	if err != nil {
		m.B.unanswer(est, maxOut)
		return r, err
	}
	if m.AuthorizationDigest != "" {
		if err := m.bind(seq, nonce, &r); err != nil {
			m.B.unanswer(est, maxOut)
			return Result{}, err
		}
		if r.Attestation != nil {
			m.B.settle(est, maxOut, r.InputTokens, r.OutputTokens)
		}
	}
	switch {
	case m.ModelID == "":
		m.ModelID, m.ModelVersion = r.ModelID, r.ModelVersion
	case m.ModelID != r.ModelID || m.ModelVersion != r.ModelVersion:
		m.ModelID, m.ModelVersion = "mixed", "mixed"
	}
	return r, nil
}

func (m *Metered) bind(seq int, nonce string, r *Result) error {
	if r.Attestation == nil {
		if m.binding != nil {
			return fmt.Errorf("%w: an answer without attestation in a run whose earlier answers were attested", ErrAttestation)
		}
		m.unattested = true
		return nil
	}
	if m.unattested {
		return fmt.Errorf("%w: an attested answer in a run whose earlier answers were not attested", ErrAttestation)
	}
	p, err := modelattest.Open(*r.Attestation)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAttestation, err)
	}
	switch {
	case p.Nonce != nonce:
		return fmt.Errorf("%w: the attestation names another nonce than call %d", ErrAttestation, seq)
	case p.OutputSHA256 != modelattest.OutputSHA256(r.Output):
		return fmt.Errorf("%w: output_sha256 is not the sha256 of the delivered output", ErrAttestation)
	case p.InputTokens != r.InputTokens || p.OutputTokens != r.OutputTokens:
		return fmt.Errorf("%w: the attested usage differs from the reported usage", ErrAttestation)
	case m.binding != nil && !modelattest.SameProvider(p, m.binding):
		return fmt.Errorf("%w: the attestation names another provider configuration than the earlier calls", ErrAttestation)
	}
	if m.binding == nil {
		m.binding = modelattest.NewBinding(p)
	}
	m.binding.Calls = append(m.binding.Calls, record.ModelCall{Seq: seq, Nonce: nonce, OutputSHA256: p.OutputSHA256, InputTokens: p.InputTokens,
		OutputTokens: p.OutputTokens, Attestation: *r.Attestation})
	return nil
}

// Binding returns the record binding of the attested calls (nil when no answer was attested).
func (m *Metered) Binding() *record.ModelBinding {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.binding
}

// HTTP is a minimal JSON provider: POST {"input","max_output_tokens"[,"nonce"]} -> {"output","model_id","model_version","input_tokens","output_tokens"
// [,"attestation"]}. "nonce" is sent when the caller set one (WithNonce); "attestation" is the ADP provider service's DSSE envelope, returned as given
// (the caller checks it). This is the request/response of ADP's POST /evaluate (docs/architecture/model-call-attestation.md section 2).
// It is deliberately vendor neutral; a gateway adapter sits behind it. The URL must be https unless AllowInsecure is set (tests, loopback).
type HTTP struct {
	URL           string
	Token         string // held by the runner only
	AllowInsecure bool
	Client        *http.Client
}

func (h *HTTP) Name() string { return "http:" + h.URL }

func (h *HTTP) Complete(ctx context.Context, prompt string, maxOut int) (Result, error) {
	if len(h.URL) < 8 || (h.URL[:8] != "https://" && !h.AllowInsecure) {
		return Result{}, errors.New("provider url must be https")
	}
	in := map[string]any{"input": prompt, "max_output_tokens": maxOut}
	if n := NonceFrom(ctx); n != "" {
		in["nonce"] = n
	}
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("content-type", "application/json")
	if h.Token != "" {
		req.Header.Set("authorization", "Bearer "+h.Token)
	}
	c := h.Client
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Result{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("provider status %d", resp.StatusCode)
	}
	var r Result
	if err := json.Unmarshal(b, &r); err != nil {
		return Result{}, fmt.Errorf("provider response: %w", err)
	}
	if r.ModelID == "" || r.ModelVersion == "" {
		return Result{}, errors.New("provider response lacks model id/version; refusing unattributed model output")
	}
	return r, nil
}
