// Package evalauth implements the Evaluation Authorization v1 payload (docs/EVALUATION_AUTHORIZATION.md): a separate signed payload type that
// permits exactly one isolated evaluation run of one artifact tree digest, and nothing else.
package evalauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
)

const (
	PayloadType   = "application/vnd.skeval.evaluation-authorization.v1+json"
	SchemaVersion = "skeval.evaluation-authorization/v1"
	MaxLifetime   = time.Hour

	AudienceRunner = "skeval-runner"
	AudienceSkrun  = "skrun-evaluation"
)

type Grants struct {
	Execution bool `json:"execution"`
	Admission bool `json:"admission"`
	Promotion bool `json:"promotion"`
}

type ModelBudget struct {
	MaxRequests     int `json:"max_requests"`
	MaxInputTokens  int `json:"max_input_tokens"`
	MaxOutputTokens int `json:"max_output_tokens"`
}

type Limits struct {
	TimeoutSeconds int   `json:"timeout_seconds"`
	MaxMemoryMB    int   `json:"max_memory_mb"`
	MaxPIDs        int   `json:"max_pids"`
	MaxOutputBytes int64 `json:"max_output_bytes"`
	MaxCPUSeconds  int   `json:"max_cpu_seconds"`
	// MaxExecutions is the number of sandbox executions (one per case) the authorization pays for; the runner refuses a specification with more cases,
	// skrun's ledger refuses the (MaxExecutions+1)th execution.
	MaxExecutions int `json:"max_executions"`
}

// ExecutablePin pins one binary (a command or an interpreter) an evaluation may start, by base name and the sha256 of the file skrun resolves.
type ExecutablePin struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type Capabilities struct {
	Network         string       `json:"network"` // none | stub-only
	Secrets         []string     `json:"secrets"` // must be empty
	ProductionData  bool         `json:"production_data"`
	HostCredentials bool         `json:"host_credentials"`
	DockerSocket    bool         `json:"docker_socket"`
	WorkspaceWrite  bool         `json:"workspace_write"`
	Model           string       `json:"model"` // scripted | provider
	ModelBudget     *ModelBudget `json:"model_budget,omitempty"`
	Limits          Limits       `json:"limits"`
	// Executables are the binaries the evaluation may start; at least one (an evaluation never runs whatever is on the PATH).
	Executables []ExecutablePin `json:"executables"`
}

type Payload struct {
	SchemaVersion   string       `json:"schema_version"`
	AuthorizationID string       `json:"authorization_id"`
	Purpose         string       `json:"purpose"`
	Environment     string       `json:"environment"`
	Audience        string       `json:"audience"`
	ArtifactDigest  string       `json:"artifact_digest"`
	PackageDigest   string       `json:"package_digest,omitempty"`
	SpecDigest      string       `json:"spec_digest"`
	SuiteDigest     string       `json:"suite_digest"`
	RunnerKeyID     string       `json:"runner_key_id"`
	TaskID          string       `json:"task_id"`
	RunID           string       `json:"run_id"`
	IssuedAt        string       `json:"issued_at"`
	ExpiresAt       string       `json:"expires_at"`
	Capabilities    Capabilities `json:"capabilities"`
	Grants          Grants       `json:"grants"`
	IssuedBy        string       `json:"issued_by"`
	KeyID           string       `json:"key_id"`
}

// Expectation is what the consumer requires the authorization to be bound to.
type Expectation struct {
	Environment    string
	Audience       string
	ArtifactDigest string // recomputed from the directory about to run
	SpecDigest     string
	SuiteDigest    string
	RunnerKeyID    string
	Now            time.Time
	Trusted        map[string]ed25519.PublicKey // evaluation-authorizer keys
}

var (
	ErrReplay = errors.New("evaluation authorization was already used")
	idRe      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// NewID returns a random authorization id.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Sign wraps a payload (issuer side; used by skgate's assurance mode, by tests and by key ceremonies). It does not validate content so that
// tests can build invalid authorizations; consumers validate in Verify.
func Sign(priv ed25519.PrivateKey, p Payload) (dsse.Envelope, error) {
	p.KeyID = dsse.KeyID(priv.Public().(ed25519.PublicKey))
	b, err := canon.Canonical(p)
	if err != nil {
		return dsse.Envelope{}, err
	}
	return dsse.Sign(priv, PayloadType, b), nil
}

// Verified is a validated authorization plus the identifying digest used in audit records.
type Verified struct {
	Payload  Payload
	Digest   string // sha256 of the exact payload bytes
	Envelope dsse.Envelope
}

// Verify applies every rule of docs/EVALUATION_AUTHORIZATION.md section 4 except single use (see ReplayStore). Fail closed.
func Verify(env dsse.Envelope, e Expectation) (*Verified, error) {
	payload, keyID, err := dsse.Verify(env, PayloadType, e.Trusted)
	if err != nil {
		return nil, fmt.Errorf("evaluation authorization: %w", err)
	}
	var p Payload
	if err := canon.StrictDecode(payload, &p); err != nil {
		return nil, fmt.Errorf("evaluation authorization payload: %w", err)
	}
	if err := p.validate(e, keyID); err != nil {
		return nil, fmt.Errorf("evaluation authorization: %w", err)
	}
	return &Verified{Payload: p, Digest: canon.Digest(payload), Envelope: env}, nil
}

func (p *Payload) validate(e Expectation, signerKeyID string) error {
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version %q", p.SchemaVersion)
	}
	if p.KeyID != signerKeyID {
		return errors.New("payload key_id does not match the signing key")
	}
	if !idRe.MatchString(p.AuthorizationID) || !idRe.MatchString(p.TaskID) || !idRe.MatchString(p.RunID) {
		return errors.New("authorization_id, task_id and run_id are required and must be plain identifiers")
	}
	if p.Purpose != "evaluation" {
		return fmt.Errorf("purpose %q is not evaluation", p.Purpose)
	}
	if !strings.HasPrefix(p.Environment, "assurance-") || p.Environment != e.Environment {
		return fmt.Errorf("environment %q is not this assurance environment %q", p.Environment, e.Environment)
	}
	if p.Audience != e.Audience {
		return fmt.Errorf("audience %q, want %q", p.Audience, e.Audience)
	}
	if !canon.ValidDigest(p.ArtifactDigest) || p.ArtifactDigest != e.ArtifactDigest {
		return fmt.Errorf("artifact digest %q is not the tree about to run (%s)", p.ArtifactDigest, e.ArtifactDigest)
	}
	if p.PackageDigest != "" && !canon.ValidDigest(p.PackageDigest) {
		return errors.New("package_digest malformed")
	}
	if p.SpecDigest != e.SpecDigest || p.SuiteDigest != e.SuiteDigest {
		return errors.New("authorization is bound to a different specification")
	}
	if p.RunnerKeyID != e.RunnerKeyID {
		return errors.New("authorization was issued to another runner")
	}
	iat, err1 := time.Parse(time.RFC3339, p.IssuedAt)
	exp, err2 := time.Parse(time.RFC3339, p.ExpiresAt)
	if err1 != nil || err2 != nil {
		return errors.New("issued_at/expires_at must be RFC 3339")
	}
	if e.Now.Before(iat) {
		return errors.New("authorization is not yet valid")
	}
	if !e.Now.Before(exp) {
		return errors.New("authorization has expired")
	}
	if exp.Sub(iat) > MaxLifetime || !exp.After(iat) {
		return errors.New("authorization lifetime exceeds one hour")
	}
	if p.Grants != (Grants{}) {
		return errors.New("an evaluation authorization grants no execution, admission or promotion")
	}
	return p.Capabilities.validate()
}

func (c *Capabilities) validate() error {
	if c.Network != "none" && c.Network != "stub-only" {
		return fmt.Errorf("network %q is not allowed", c.Network)
	}
	if len(c.Secrets) != 0 {
		return errors.New("secrets must be empty")
	}
	if c.ProductionData || c.HostCredentials || c.DockerSocket {
		return errors.New("production data, host credentials and docker socket are never granted")
	}
	switch c.Model {
	case "scripted":
		if c.ModelBudget != nil {
			return errors.New("model_budget only applies to model=provider")
		}
	case "provider":
		b := c.ModelBudget
		if b == nil || b.MaxRequests <= 0 || b.MaxInputTokens <= 0 || b.MaxOutputTokens <= 0 {
			return errors.New("provider mode requires an explicit positive model_budget")
		}
	default:
		return fmt.Errorf("model %q", c.Model)
	}
	if len(c.Executables) == 0 || len(c.Executables) > 32 {
		return errors.New("the authorization pins no executable (capabilities.executables)")
	}
	seenPin := map[string]bool{}
	for _, x := range c.Executables {
		if x.Name == "" || x.Name != filepath.Base(x.Name) || x.Name == "." || x.Name == ".." || !canon.ValidDigest(x.SHA256) || seenPin[x.Name] {
			return fmt.Errorf("executable pin %q is malformed or duplicated (a base name and sha256:<hex>)", x.Name)
		}
		seenPin[x.Name] = true
	}
	l := c.Limits
	if l.TimeoutSeconds < 1 || l.TimeoutSeconds > 600 || l.MaxMemoryMB < 1 || l.MaxMemoryMB > 4096 || l.MaxPIDs < 1 || l.MaxPIDs > 512 ||
		l.MaxOutputBytes < 1 || l.MaxOutputBytes > 16<<20 || l.MaxCPUSeconds < 1 || l.MaxCPUSeconds > 600 || l.MaxExecutions < 1 || l.MaxExecutions > 256 {
		return errors.New("limits missing or outside the permitted range")
	}
	return nil
}

// ReplayStore makes an authorization single use. Consuming is an atomic exclusive create; a crash after consume does not unconsume.
type ReplayStore struct{ Dir string }

func (r ReplayStore) Consume(id string) error {
	if r.Dir == "" || !idRe.MatchString(id) {
		return errors.New("replay store not configured or id invalid")
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(r.Dir, id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return ErrReplay
		}
		return err
	}
	return f.Close()
}
