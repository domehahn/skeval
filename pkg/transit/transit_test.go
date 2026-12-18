package transit_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/transit"
	"github.com/domehahn/skeval/pkg/trust"
	"github.com/domehahn/skeval/pkg/verifier"
)

// Runner and verifier sign through Transit: the record and the Verified Evaluation are ordinary envelopes under the Transit public key, which is
// the key registered as evaluation-runner / evaluation-verifier. Neither process holds a private key.
func TestRunnerAndVerifierSignThroughTransit(t *testing.T) {
	k := testkit.NewKeys()
	rs := testkit.NewTransitStub(t, "skeval-runner", k.Runner)
	vs := testkit.NewTransitStub(t, "skeval-verifier", k.Verifier)
	rsig, err := transit.New(transit.Config{Addr: rs.URL, Key: rs.Name, Token: rs.Token})
	if err != nil {
		t.Fatal(err)
	}
	vsig, err := transit.New(transit.Config{Addr: vs.URL, Key: vs.Name, Token: vs.Token})
	if err != nil {
		t.Fatal(err)
	}
	s := testkit.BaselineSpec("a")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	cfg := testkit.FakeConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{}))
	cfg.RunnerKey, cfg.Signer = nil, rsig
	rec, env, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Signs.Load() != 1 || rec.Runner.KeyID != dsse.KeyID(rsig.Public()) {
		t.Fatalf("signs=%d key=%s", rs.Signs.Load(), rec.Runner.KeyID)
	}
	if _, _, err := dsse.Verify(*env, record.PayloadType, k.Roots(t).Keys(trust.PurposeRunner)); err != nil {
		t.Fatal(err)
	}
	res, err := verifier.Verify(verifier.Input{Envelope: *env, Spec: s, Trust: k.Roots(t), Policy: testkit.VerifierPolicy(), ArtifactDir: pkg.TreeDir,
		Signer: vsig, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.OpenVerified(res.Envelope, k.Roots(t).Keys(trust.PurposeVerifier), time.Now()); err != nil || vs.Signs.Load() != 1 {
		t.Fatalf("verified evaluation: %v signs=%d", err, vs.Signs.Load())
	}
	// exactly one of key and signer
	cfg = testkit.FakeConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{}))
	cfg.Signer = rsig
	if _, _, err := runner.Run(context.Background(), cfg); err == nil {
		t.Fatal("runner key and runner signer together")
	}
}

// Every way the custody service can misbehave is a refusal: no envelope is produced.
func TestTransitRefusesBadAnswersAndConfig(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	s := testkit.NewTransitStub(t, "k", key)
	sg, err := transit.New(transit.Config{Addr: s.URL, Key: "k", Token: s.Token})
	if err != nil {
		t.Fatal(err)
	}
	for name, bend := range map[string]func(string) string{
		"signature by another key": func(string) string {
			return "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(other, []byte("x")))
		},
		"other version": func(sig string) string { return strings.Replace(sig, "vault:v1:", "vault:v2:", 1) },
		"no prefix":     func(sig string) string { return strings.TrimPrefix(sig, "vault:v1:") },
		"not base64":    func(string) string { return "vault:v1:@@@" },
		"tampered":      func(sig string) string { b := []byte(sig); b[len(b)-3] ^= 1; return string(b) },
	} {
		s.Misbehave = bend
		if _, err := dsse.SignWith(sg, "application/x", []byte("{}")); err == nil {
			t.Errorf("%s: signed anyway", name)
		}
	}
	for name, c := range map[string]transit.Config{
		"plain http to a remote host": {Addr: "http://example.com", Key: "k", Token: "t"},
		"no token":                    {Addr: s.URL, Key: "k"},
		"wrong token":                 {Addr: s.URL, Key: "k", Token: "nope"},
		"bad key name":                {Addr: s.URL, Key: "../k", Token: s.Token},
		"credentials in the address":  {Addr: strings.Replace(s.URL, "http://", "http://u:p@", 1), Key: "k", Token: s.Token},
	} {
		if _, err := transit.New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
