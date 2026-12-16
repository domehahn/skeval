package testkit

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/sandbox"
)

// Gate is a TEST-ONLY stand-in for skgate in assurance mode. It issues skgate-shaped execution authorizations for one evaluation run and
// serves the consume/status/complete API that `skrun exec --production` calls. It lives in internal/testkit and is never part of a shipped
// binary: production deployments use the real skgate (assurance mode, to be implemented per docs/EVALUATION_AUTHORIZATION.md).
type Gate struct {
	Token string
	Env   string
	key   ed25519.PrivateKey
	srv   *httptest.Server
	mu    sync.Mutex
	used  map[string]string    // authorization id -> attempt id
	auth  map[string][2]string // authorization id -> {decision id, admission digest}
	dec   map[string]string    // decision id -> admission digest
	// Issued counts issued authorizations; Consumed counts consumes (tests assert the run really went through the gate).
	Issued, Consumed int
}

func NewGate(t testing.TB, key ed25519.PrivateKey, env string) *Gate {
	g := &Gate{Token: "test-gate-token", Env: env, key: key, used: map[string]string{}, auth: map[string][2]string{}, dec: map[string]string{}}
	g.srv = httptest.NewServer(http.HandlerFunc(g.handle))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *Gate) URL() string { return g.srv.URL }

// KeySetFile writes the gate's public key (hex) the way skrun's --skgate-key-file expects it.
func (g *Gate) KeySetFile(t testing.TB) string {
	p := filepath.Join(t.TempDir(), "gate.pub")
	if err := os.WriteFile(p, []byte(hex.EncodeToString(g.key.Public().(ed25519.PublicKey))), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (g *Gate) sign(typ string, v any) []byte {
	b, _ := json.Marshal(v)
	return mustJSON(dsse.Sign(g.key, typ, b))
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func (g *Gate) keyID() string { return dsse.KeyID(g.key.Public().(ed25519.PublicKey)) }

type authPayload struct {
	SchemaVersion   string              `json:"schema_version"`
	AuthorizationID string              `json:"authorization_id"`
	DecisionID      string              `json:"decision_id"`
	Audience        string              `json:"audience"`
	Environment     string              `json:"environment"`
	Tenant          string              `json:"tenant,omitempty"`
	ArtifactDigest  string              `json:"artifact_digest"`
	PackageDigest   string              `json:"package_digest,omitempty"`
	PolicyDigest    string              `json:"policy_digest"`
	RunID           string              `json:"run_id"`
	TaskID          string              `json:"task_id,omitempty"`
	Commands        []string            `json:"commands"`
	MaxUses         int                 `json:"max_uses"`
	IssuedAt        string              `json:"issued_at"`
	ExpiresAt       string              `json:"expires_at"`
	IssuedBy        string              `json:"issued_by"`
	KeyID           string              `json:"key_id"`
	Policy          sandbox.SkPolicy    `json:"runtime_policy"`
	Executables     []map[string]string `json:"executables,omitempty"`
}

// Issue implements sandbox.Issuer.
func (g *Gate) Issue(_ context.Context, r sandbox.IssueRequest) ([]byte, error) {
	now := time.Now().UTC()
	pol := sandbox.SkPolicy{SchemaVersion: "1.0.0", ArtifactDigest: r.ArtifactDigest, AllowedCommands: []string{filepath.Base(r.Command)}, AllowedSecrets: []string{},
		AllowWorkspaceWrite: r.WorkspaceWrite, TimeoutSeconds: r.TimeoutSeconds, MaxOutputBytes: r.MaxOutputBytes}
	pb, _ := json.Marshal(pol)
	bin, err := os.ReadFile(r.Command)
	if err != nil {
		return nil, err
	}
	bs := sha256.Sum256(bin)
	p := authPayload{SchemaVersion: "skgate.execution-authorization/v1", AuthorizationID: evalauth.NewID(), DecisionID: "dec-" + evalauth.NewID()[:8], Audience: "skrun",
		Environment: g.Env, ArtifactDigest: r.ArtifactDigest, PackageDigest: r.PackageDigest, PolicyDigest: canon.Digest(pb), RunID: r.RunID, Commands: pol.AllowedCommands,
		MaxUses: 1, IssuedAt: now.Add(-time.Second).Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339), IssuedBy: "test-assurance-gate",
		KeyID: g.keyID(), Policy: pol, Executables: []map[string]string{{"command": filepath.Base(r.Command), "path": r.Command, "sha256": "sha256:" + hex.EncodeToString(bs[:])}}}
	adm := r.ArtifactDigest
	if r.PackageDigest != "" {
		adm = r.PackageDigest
	}
	g.mu.Lock()
	g.Issued++
	g.auth[p.AuthorizationID] = [2]string{p.DecisionID, adm}
	g.dec[p.DecisionID] = adm
	g.mu.Unlock()
	return mustJSON(map[string]json.RawMessage{"signed_authorization": g.sign("application/vnd.skgate.execution-authorization.v1+json", p)}), nil
}

func (g *Gate) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+g.Token {
		http.Error(w, `{"error":{"code":"unauthorized","message":"token"}}`, http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	now := time.Now().UTC().Format(time.RFC3339)
	switch {
	case r.Method == http.MethodPost && len(parts) == 5 && parts[2] == "execution-authorizations" && parts[4] == "consume":
		var body map[string]string
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		_ = json.Unmarshal(b, &body)
		g.mu.Lock()
		prev, seen := g.used[parts[3]]
		if seen && prev != body["attempt_id"] {
			g.mu.Unlock()
			http.Error(w, `{"error":{"code":"spent","message":"single use"}}`, http.StatusConflict)
			return
		}
		g.used[parts[3]] = body["attempt_id"]
		g.Consumed++
		g.mu.Unlock()
		p := map[string]any{"schema_version": "skgate.consumption/v1", "authorization_id": parts[3], "decision_id": "", "run_id": body["run_id"], "attempt_id": body["attempt_id"],
			"artifact_digest": body["artifact_digest"], "environment": body["environment"], "use_number": 1, "max_uses": 1, "replay": false, "consumed_at": now,
			"issued_at": now, "issued_by": "test-assurance-gate", "key_id": g.keyID()}
		// decision_id must equal the authorization's; skrun sends none, so the stub echoes it from the issued id prefix map.
		g.mu.Lock()
		p["decision_id"] = g.auth[parts[3]][0]
		g.mu.Unlock()
		_, _ = w.Write(mustJSON(map[string]json.RawMessage{"signed_consumption": g.sign("application/vnd.skgate.consumption.v1+json", p)}))
	case r.Method == http.MethodGet && len(parts) == 5 && parts[2] == "decisions" && parts[4] == "status":
		p := map[string]any{"schema_version": "skgate.status/v1", "decision_id": parts[3], "status": "valid", "valid": true, "artifact_digest": g.digestOf(parts[3]),
			"environment": g.Env, "nonce": r.URL.Query().Get("nonce"), "issued_at": now, "expires_at": time.Now().UTC().Add(time.Minute).Format(time.RFC3339),
			"issued_by": "test-assurance-gate", "key_id": g.keyID()}
		_, _ = w.Write(mustJSON(map[string]json.RawMessage{"signed_status": g.sign("application/vnd.skgate.status.v1+json", p)}))
	case r.Method == http.MethodPost && len(parts) == 5 && parts[4] == "complete":
		_, _ = w.Write([]byte(`{}`))
	default:
		http.NotFound(w, r)
	}
}

func (g *Gate) digestOf(decID string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.dec[decID]
}
