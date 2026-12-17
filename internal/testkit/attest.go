package testkit

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/modelattest"
	"github.com/domehahn/skeval/pkg/modelio"
)

// Attested provider configuration of the test double of ADP's POST /evaluate.
const (
	AttestProvider = "scaleway"
	AttestHost     = "api.scaleway.ai"
	AttestProject  = "11111111-2222-3333-4444-555555555555"
	AttestModelRef = "scaleway/test-model"
	AttestModel    = "test-model"
)

// AttestRegistryDigest is the registry fingerprint the test double attests.
var AttestRegistryDigest = strings.Repeat("ab", 32)

// AttestedCall is what the attesting provider is about to answer for one call; Mutate may change it (and the payload) before signing.
type AttestedCall struct {
	Seq     int // 0-based call index seen by this provider
	Nonce   string
	Output  string
	Payload modelattest.Payload
	Key     ed25519.PrivateKey
	// Envelope, when set by Mutate, replaces the signed attestation; Omit drops it.
	Envelope *dsse.Envelope
	Omit     bool
}

// SignAttestation signs a payload as the ADP provider service would (canonical JSON, DSSE, Ed25519).
func SignAttestation(key ed25519.PrivateKey, p modelattest.Payload) dsse.Envelope {
	b, err := canon.Canonical(p)
	if err != nil {
		panic(err)
	}
	return dsse.Sign(key, modelattest.PayloadType, b)
}

// AttestedPayload is the payload the test double signs for one call.
func AttestedPayload(nonce, output string, in, out int) modelattest.Payload {
	return modelattest.Payload{Schema: modelattest.Schema, Kind: modelattest.Kind, Provider: AttestProvider, Adapter: AttestProvider, Host: AttestHost,
		Project: AttestProject, ModelRef: AttestModelRef, Model: AttestModel, RegistryDigest: AttestRegistryDigest, Nonce: nonce,
		RequestSHA256: modelattest.OutputSHA256("request:" + nonce), OutputSHA256: modelattest.OutputSHA256(output), InputTokens: in, OutputTokens: out,
		IssuedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z")}
}

// AttestingProvider is a loopback test double of ADP's POST /evaluate: it requires the strict request {input, max_output_tokens, nonce} and answers
// with a fixed output and an attestation signed by key over the nonce it was given. mutate (optional) tampers with a call before it is signed.
func AttestingProvider(t testing.TB, key ed25519.PrivateKey, answer string, calls *int, mutate func(*AttestedCall)) modelio.Provider {
	var mu sync.Mutex
	seq := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if calls != nil {
			*calls++
		}
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Input           string `json:"input"`
			MaxOutputTokens int    `json:"max_output_tokens"`
			Nonce           string `json:"nonce"`
		}
		if err := canon.StrictDecode(raw, &req); err != nil || len(req.Nonce) != 64 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		c := &AttestedCall{Seq: seq, Nonce: req.Nonce, Output: answer, Key: key, Payload: AttestedPayload(req.Nonce, answer, 7, 3)}
		seq++
		if mutate != nil {
			mutate(c)
		}
		resp := map[string]any{"output": c.Output, "model_id": c.Payload.Model, "model_version": c.Payload.RegistryDigest,
			"input_tokens": c.Payload.InputTokens, "output_tokens": c.Payload.OutputTokens}
		switch {
		case c.Omit:
		case c.Envelope != nil:
			resp["attestation"] = *c.Envelope
		default:
			resp["attestation"] = SignAttestation(c.Key, c.Payload)
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return &modelio.HTTP{URL: srv.URL, AllowInsecure: true}
}
