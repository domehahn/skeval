package verifier_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/sandbox"
	"github.com/domehahn/skeval/pkg/trust"
	"github.com/domehahn/skeval/pkg/verifier"
)

// nativeRecord turns the fixture's record into one that claims skrun's native evaluation mode with the given skrun authorization (a twin made by
// mutate, signed by key).
func nativeRecord(t *testing.T, f *fixture, key ed25519.PrivateKey, mutate func(*evalauth.Payload)) dsse.Envelope {
	raw, err := base64.StdEncoding.DecodeString(f.rec.Authorization.Envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var p evalauth.Payload
	if err := canon.StrictDecode(raw, &p); err != nil {
		t.Fatal(err)
	}
	p.AuthorizationID, p.Audience = evalauth.NewID(), evalauth.AudienceSkrun
	if mutate != nil {
		mutate(&p)
	}
	twin, err := evalauth.Sign(key, p)
	if err != nil {
		t.Fatal(err)
	}
	digest := ""
	if v, err := evalauth.Verify(twin, evalauth.Expectation{Environment: p.Environment, Audience: evalauth.AudienceSkrun, ArtifactDigest: p.ArtifactDigest,
		SpecDigest: p.SpecDigest, SuiteDigest: p.SuiteDigest, RunnerKeyID: p.RunnerKeyID, Now: time.Now(), Trusted: f.k.Roots(t).Keys(trust.PurposeAuthorizer)}); err == nil {
		digest = v.Digest
	}
	return resign(t, f, func(r *record.Record) {
		r.Isolation.Bridge = sandbox.BridgeNative
		r.Isolation.SkrunAuthorizationID, r.Isolation.SkrunAuthorization, r.Isolation.SkrunAuthorizationDigest = p.AuthorizationID, twin, digest
	})
}

func (f *fixture) verifyNative(t *testing.T, env dsse.Envelope) error {
	p := verifier.DefaultPolicy(testkit.Environment)
	p.AllowedBackends = append(p.AllowedBackends, f.rec.Isolation.Backend)
	_, err := verifier.Verify(verifier.Input{Envelope: env, Spec: f.s, Trust: f.k.Roots(t), Policy: p, VerifierKey: f.k.Verifier, Now: time.Now()})
	return err
}

// In native mode the skrun authorization must be the TWIN of the runner's: another id, the same task, run, key and capabilities, signed by an authorizer.
// And every receipt must be a skrun evaluation-mode receipt bound to it (the fake sandbox's receipts are not).
func TestNativeModeRequiresAProperTwinAndEvaluationReceipts(t *testing.T) {
	f := newFixture(t, "")
	for name, c := range map[string]struct {
		key    ed25519.PrivateKey
		mutate func(*evalauth.Payload)
		want   string
	}{
		"the same authorization id": {f.k.Authorizer, func(p *evalauth.Payload) { p.AuthorizationID = f.rec.Authorization.ID }, "not the twin"},
		"other capabilities":        {f.k.Authorizer, func(p *evalauth.Payload) { p.Capabilities.Limits.MaxPIDs-- }, "not the twin"},
		"another run":               {f.k.Authorizer, func(p *evalauth.Payload) { p.RunID = "other-run" }, "not the twin"},
		"signed by a runner key":    {f.k.Runner, nil, "skrun authorization"},
	} {
		err := f.verifyNative(t, nativeRecord(t, f, c.key, c.mutate))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a proper twin passes those rules and is then stopped by the receipts: the fake sandbox's receipts are no evaluation-mode receipts
	err := f.verifyNative(t, nativeRecord(t, f, f.k.Authorizer, nil))
	if err == nil || !strings.Contains(err.Error(), "not an evaluation receipt") {
		t.Fatalf("a proper twin with non-evaluation receipts: %v", err)
	}
}
