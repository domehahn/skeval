package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/modelio"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/sandbox"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/transit"
	"github.com/domehahn/skeval/pkg/treedigest"
	"github.com/domehahn/skeval/pkg/trust"
	"github.com/domehahn/skeval/pkg/verifier"
)

func readKey(path string) (ed25519.PrivateKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %s must not be accessible by group or others", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("key file must contain a hex-encoded 64-byte Ed25519 private key")
	}
	return ed25519.PrivateKey(raw), nil
}

func readEnvelope(path string) (dsse.Envelope, error) {
	var env dsse.Envelope
	b, err := os.ReadFile(path)
	if err != nil {
		return env, err
	}
	return env, json.Unmarshal(b, &env)
}

func handleSpec(args []string) error {
	if len(args) != 2 || args[0] != "validate" {
		return errors.New("usage: skeval spec validate <spec.json>")
	}
	s, _, err := spec.Load(args[1])
	if err != nil {
		return err
	}
	d, _ := s.Digest()
	sd, _ := s.SuitesDigest()
	fmt.Printf("spec valid\nspec_digest=%s\nsuite_digest=%s\n", d, sd)
	return nil
}

// handleKeygen creates a key for tests and key ceremonies. Production keys come from the organization's KMS/HSM procedures, not from here.
func handleKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "private key file to create (0600)")
	purpose := fs.String("purpose", "", "evaluation-runner | evaluation-verifier | evaluation-authorizer | runtime-receipt")
	name := fs.String("name", "", "identity name bound to the key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || *purpose == "" || *name == "" {
		return errors.New("--out, --purpose and --name are required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(hex.EncodeToString(priv) + "\n"); err != nil {
		return err
	}
	_ = f.Close()
	b, _ := json.MarshalIndent(trust.MakeEntry(pub, *purpose, *name), "", "  ")
	fmt.Printf("%s\n", b) // add this entry to the trust roots of every consumer
	return nil
}

func handleRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	specPath := fs.String("spec", "", "evaluation specification (json)")
	art := fs.String("artifact-dir", "", "unpacked artifact tree")
	pkg := fs.String("package", "", "package archive the tree was unpacked from (optional; skrun re-verifies the mapping)")
	authPath := fs.String("authorization", "", "evaluation authorization of audience skeval-runner (DSSE json)")
	skrunAuthPath := fs.String("skrun-authorization", "", "twin evaluation authorization of audience skrun-evaluation (DSSE json); skrun verifies and spends it per case")
	trustPath := fs.String("trust", "", "trust roots")
	keyPath := fs.String("runner-key", "", "runner private key file (0600)")
	env := fs.String("environment", "", "assurance-* environment")
	standIn := fs.Bool("stand-in", false, "label the evaluation as driven by a stand-in (test double, fake agent); skil and skgate refuse such evaluations for production")
	replay := fs.String("replay-dir", "", "directory that records consumed authorization ids (the runner's ledger)")
	skrunReplay := fs.String("skrun-replay-dir", "", "skrun's own single-use ledger (--evaluation-replay-dir)")
	authorizerKey := fs.String("authorizer-key-file", "", "evaluation-authorizer public key file (hex or key set) skrun verifies the authorization with")
	out := fs.String("out", "evaluation-record.dsse.json", "signed record output")
	skrunBin := fs.String("skrun", "skrun", "skrun binary (must support `exec --evaluation`)")
	receiptKey := fs.String("receipt-key", "", "skrun receipt signing key file (hex 64-byte, 0600); its public key must be a runtime-receipt root")
	agentDriver := fs.String("agent-driver", "", "absolute path of the agent driver that runs agent cases (run.agent adp-harness) through the ADP agent harness")
	agentDriverDigest := fs.String("agent-driver-digest", "", "sha256 pin of the agent driver (sha256:<64 hex>); the run is refused when the file differs")
	providerURL := fs.String("provider-url", "", "model provider endpoint (https); used only when the authorization grants model=provider")
	providerTokenEnv := fs.String("provider-token-env", "", "name of the environment variable that holds the provider token (the token is never a flag)")
	tf := addTransitFlags(fs, "evaluation-runner")
	graderURL := fs.String("grader-url", "", "grader model endpoint (https) for model_graded assertions; without it they are recorded not_executed")
	graderTokenEnv := fs.String("grader-token-env", "", "name of the environment variable that holds the grader token (the token is never a flag)")
	graderPins := fs.String("grader-pins", "", "json file: [{\"model_id\",\"model_version\",\"rubric_digest\"}] grader pins; without a pin a model grade is advisory only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for name, v := range map[string]string{"spec": *specPath, "artifact-dir": *art, "authorization": *authPath, "skrun-authorization": *skrunAuthPath, "trust": *trustPath,
		"environment": *env, "replay-dir": *replay, "skrun-replay-dir": *skrunReplay, "authorizer-key-file": *authorizerKey, "receipt-key": *receiptKey} {
		if v == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}
	s, _, err := spec.Load(*specPath)
	if err != nil {
		return err
	}
	roots, err := trust.Load(*trustPath)
	if err != nil {
		return err
	}
	rs, err := tf.signer(*keyPath, "runner-key")
	if err != nil {
		return err
	}
	rck, err := readKey(*receiptKey)
	if err != nil {
		return err
	}
	auth, err := readEnvelope(*authPath)
	if err != nil {
		return err
	}
	sauth, err := readEnvelope(*skrunAuthPath)
	if err != nil {
		return err
	}
	pd := ""
	if *pkg != "" {
		if pd, err = treedigest.FileDigest(*pkg); err != nil {
			return err
		}
	}
	if (*agentDriver == "") != (*agentDriverDigest == "") {
		return errors.New("--agent-driver and --agent-driver-digest go together")
	}
	var provider modelio.Provider
	if *providerURL != "" {
		h := &modelio.HTTP{URL: *providerURL}
		if *providerTokenEnv != "" {
			h.Token = os.Getenv(*providerTokenEnv)
			if h.Token == "" {
				return fmt.Errorf("environment variable %s (--provider-token-env) is empty", *providerTokenEnv)
			}
		}
		provider = h
	}
	var grader modelio.Provider
	if *graderURL != "" {
		h := &modelio.HTTP{URL: *graderURL}
		if *graderTokenEnv != "" {
			h.Token = os.Getenv(*graderTokenEnv)
			if h.Token == "" {
				return fmt.Errorf("environment variable %s (--grader-token-env) is empty", *graderTokenEnv)
			}
		}
		grader = h
	}
	var pins []record.GraderPin
	if *graderPins != "" {
		raw, err := os.ReadFile(*graderPins)
		if err != nil {
			return err
		}
		if err := canon.StrictDecode(raw, &pins); err != nil {
			return fmt.Errorf("--grader-pins: %w", err)
		}
		if err := record.ValidateGraderPins(pins); err != nil {
			return fmt.Errorf("--grader-pins: %w", err)
		}
	}
	ctrl, err := os.MkdirTemp("", "skeval-control-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(ctrl)
	cfg := &runner.Config{StandIn: *standIn, Spec: s, ArtifactDir: *art, PackageDigest: pd, PackageArchive: *pkg, Authorization: auth, SkrunAuthorization: sauth, Trust: roots, Environment: *env,
		ReplayDir: *replay, Signer: rs, Provider: provider, Grader: grader, GraderPins: pins, AgentDriver: *agentDriver, AgentDriverDigest: *agentDriverDigest,
		Sandbox: &sandbox.Skrun{Bin: *skrunBin, Environment: *env, ReceiptKey: rck, ControlDir: ctrl, ReplayDir: *skrunReplay, AuthorizerKeyFile: *authorizerKey,
			RunnerKeyID: dsse.KeyID(rs.Public())}}
	rec, signed, err := runner.Run(context.Background(), cfg)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(signed, "", "  ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("record: %s\nexecuted_all_required=%v passed=%v counts=%+v\n", *out, rec.Summary.ExecutedAllRequired, rec.Summary.Passed, rec.Summary.Counts)
	fmt.Println("note: this record is NOT evidence. Only `skeval verify` output may feed evidence signing.")
	return nil
}

// transitFlags registers the Transit key-custody flags of one signing role (runner or verifier). The token is read from an environment variable.
type transitFlags struct{ addr, mount, key, tokenEnv *string }

func addTransitFlags(fs *flag.FlagSet, role string) transitFlags {
	return transitFlags{
		addr:     fs.String("transit-addr", "", "OpenBao/Vault address whose Transit key signs as the "+role+" (instead of a key file)"),
		mount:    fs.String("transit-mount", "transit", "Transit mount path"),
		key:      fs.String("transit-key", "", "Transit key name (ed25519) of the "+role),
		tokenEnv: fs.String("transit-token-env", "SKEVAL_TRANSIT_TOKEN", "name of the environment variable that holds the Transit token (never a flag)"),
	}
}

// signer returns the role's signer: a Transit key when --transit-key is set (then the key file flag must be empty), else the key file.
func (f transitFlags) signer(keyFile, keyFlag string) (dsse.Signer, error) {
	if *f.key == "" && *f.addr == "" {
		if keyFile == "" {
			return nil, fmt.Errorf("--%s or --transit-addr/--transit-key is required", keyFlag)
		}
		k, err := readKey(keyFile)
		if err != nil {
			return nil, err
		}
		return dsse.KeySigner{Key: k}, nil
	}
	if keyFile != "" {
		return nil, fmt.Errorf("--%s and --transit-key are exclusive", keyFlag)
	}
	return transit.New(transit.Config{Addr: *f.addr, Mount: *f.mount, Key: *f.key, Token: os.Getenv(*f.tokenEnv)})
}

func handleVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	recPath := fs.String("record", "", "signed evaluation record")
	specPath := fs.String("spec", "", "the verifier's own copy of the specification")
	trustPath := fs.String("trust", "", "verifier trust roots")
	polPath := fs.String("policy", "", "verifier policy (json)")
	keyPath := fs.String("verifier-key", "", "verifier private key file (0600)")
	art := fs.String("artifact-dir", "", "artifact tree to re-hash (recommended)")
	author := fs.String("artifact-author", "", "artifact author identity (must differ from the spec author)")
	out := fs.String("out", "verified-evaluation.dsse.json", "signed verified evaluation output")
	tf := addTransitFlags(fs, "evaluation-verifier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for name, v := range map[string]string{"record": *recPath, "spec": *specPath, "trust": *trustPath, "policy": *polPath} {
		if v == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}
	s, _, err := spec.Load(*specPath)
	if err != nil {
		return err
	}
	roots, err := trust.Load(*trustPath)
	if err != nil {
		return err
	}
	pb, err := os.ReadFile(*polPath)
	if err != nil {
		return err
	}
	pol, err := verifier.ParsePolicy(pb)
	if err != nil {
		return err
	}
	vs, err := tf.signer(*keyPath, "verifier-key")
	if err != nil {
		return err
	}
	env, err := readEnvelope(*recPath)
	if err != nil {
		return err
	}
	res, err := verifier.Verify(verifier.Input{Envelope: env, Spec: s, Trust: roots, Policy: pol, ArtifactDir: *art, ArtifactAuthor: *author, Signer: vs, Now: time.Now()})
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(res.Envelope, "", "  ")
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		return err
	}
	v := res.Verified
	fmt.Printf("verified evaluation: %s\nexecuted_all_required=%v coverage_sufficient=%v passed=%v positive=%v counts=%+v\n", *out, v.ExecutedAllRequired, v.CoverageSufficient, v.Passed, v.Positive(), v.Counts)
	if mb := v.ModelBinding; mb != nil {
		fmt.Printf("model_binding: provider=%s host=%s model_ref=%s registry_digest=%s calls=%d attestation_keys=%v\n", mb.Provider, mb.Host, mb.ModelRef, mb.RegistryDigest, mb.Calls, mb.AttestationKeyIDs)
	} else if v.ModelMode == "provider" {
		fmt.Println("model_binding: none (the provider attested no model call)")
	}
	for _, n := range res.Notes {
		fmt.Println("note:", n)
	}
	if !v.Positive() {
		os.Exit(3) // complete-but-negative and incomplete are both non-zero: a pipeline must not continue on exit 0 by accident
	}
	return nil
}
