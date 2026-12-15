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
)

type Result struct {
	Output       string `json:"output"`
	ModelID      string `json:"model_id"`
	ModelVersion string `json:"model_version"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

type Provider interface {
	Name() string
	Complete(ctx context.Context, prompt string, maxOutputTokens int) (Result, error)
}

var ErrBudget = errors.New("model budget exhausted")

// Budget enforces the hard cap granted by the authorization. The input estimate is conservative (every byte counts as a token) and is
// reserved BEFORE the call; unknown usage in a response is charged at the reserved worst case.
type Budget struct {
	MaxRequests, MaxInputTokens, MaxOutputTokens int
	mu                                           sync.Mutex
	requests, in, out                            int
}

func (b *Budget) reserve(prompt string, maxOut int) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	est := len(prompt)
	if b.MaxRequests <= 0 || b.requests+1 > b.MaxRequests || b.in+est > b.MaxInputTokens || b.out+maxOut > b.MaxOutputTokens {
		return 0, ErrBudget
	}
	b.requests++
	b.in += est
	b.out += maxOut
	return est, nil
}

func (b *Budget) Used() (requests, in, out int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.requests, b.in, b.out
}

// Metered wraps a provider with a Budget.
type Metered struct {
	P Provider
	B *Budget
	// ModelID/ModelVersion are what the provider reported for its (last) answer; a changing id/version is recorded as "mixed".
	ModelID, ModelVersion string
}

// DefaultMaxOutputTokens bounds a single call when the caller gives no cap.
const DefaultMaxOutputTokens = 1024

func (m *Metered) Name() string { return m.P.Name() }

func (m *Metered) Complete(ctx context.Context, prompt string, maxOut int) (Result, error) {
	if m.B == nil {
		return Result{}, ErrBudget
	}
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputTokens
	}
	if maxOut > m.B.MaxOutputTokens {
		maxOut = m.B.MaxOutputTokens
	}
	if _, err := m.B.reserve(prompt, maxOut); err != nil {
		return Result{}, err
	}
	r, err := m.P.Complete(ctx, prompt, maxOut)
	if err != nil {
		return r, err
	}
	switch {
	case m.ModelID == "":
		m.ModelID, m.ModelVersion = r.ModelID, r.ModelVersion
	case m.ModelID != r.ModelID || m.ModelVersion != r.ModelVersion:
		m.ModelID, m.ModelVersion = "mixed", "mixed"
	}
	return r, nil
}

// HTTP is a minimal JSON provider: POST {"input","max_output_tokens"} -> {"output","model_id","model_version","input_tokens","output_tokens"}.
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
	body, _ := json.Marshal(map[string]any{"input": prompt, "max_output_tokens": maxOut})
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
