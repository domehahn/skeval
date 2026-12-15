package runner_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/evalauth"
	"github.com/domehahn/skeval/pkg/runner"
)

func runWith(t *testing.T, mutRunner func(*evalauth.Payload), mutate func(*runner.Config, *testkit.Keys)) error {
	k := testkit.NewKeys()
	s := testkit.BaselineSpec("spec-author")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	auth := testkit.MintAuth(t, k, pkg, s, testkit.AuthOpts{Mutate: mutRunner})
	cfg := testkit.FakeConfig(t, k, pkg, s, auth)
	if mutate != nil {
		mutate(cfg, k)
	}
	_, _, err := runner.Run(context.Background(), cfg)
	return err
}

// The runner needs BOTH authorizations (audience skeval-runner and its skrun-evaluation twin) and refuses anything that is not the twin.
func TestRunnerRequiresTheSkrunTwinAuthorization(t *testing.T) {
	if err := runWith(t, nil, nil); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, mut := range map[string]func(*runner.Config, *testkit.Keys){
		"no skrun authorization":          func(c *runner.Config, k *testkit.Keys) { c.SkrunAuthorization.Payload = "" },
		"the runner authorization itself": func(c *runner.Config, k *testkit.Keys) { c.SkrunAuthorization = c.Authorization },
		"twin signed by an untrusted key": func(c *runner.Config, k *testkit.Keys) { c.SkrunAuthorization = reSign(t, k.Other, c) },
		"twin with the same authorization id": func(c *runner.Config, k *testkit.Keys) {
			c.SkrunAuthorization = reSignWith(t, k, c, func(p *evalauth.Payload) { p.AuthorizationID = authID(c) })
		},
		"twin with other capabilities": func(c *runner.Config, k *testkit.Keys) {
			c.SkrunAuthorization = reSignWith(t, k, c, func(p *evalauth.Payload) { p.Capabilities.WorkspaceWrite = !p.Capabilities.WorkspaceWrite })
		},
		"twin of another run": func(c *runner.Config, k *testkit.Keys) {
			c.SkrunAuthorization = reSignWith(t, k, c, func(p *evalauth.Payload) { p.RunID = "other-run" })
		},
		"twin of another artifact": func(c *runner.Config, k *testkit.Keys) {
			c.SkrunAuthorization = reSignWith(t, k, c, func(p *evalauth.Payload) { p.ArtifactDigest = "sha256:" + strings.Repeat("9", 64) })
		},
	} {
		if err := runWith(t, nil, mut); err == nil {
			t.Errorf("%s: the runner accepted it", name)
		}
	}
}

// One authorization pays for max_executions executions: a specification with more cases is refused before anything runs.
func TestRunnerRefusesASpecificationLargerThanTheExecutionBudget(t *testing.T) {
	err := runWith(t, func(p *evalauth.Payload) { p.Capabilities.Limits.MaxExecutions = 3 }, nil)
	if err == nil || !strings.Contains(err.Error(), "pays for 3 executions") {
		t.Fatalf("got %v", err)
	}
}

func payloadOf(t *testing.T, c *runner.Config) evalauth.Payload {
	raw, err := base64.StdEncoding.DecodeString(c.Authorization.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var p evalauth.Payload
	if err := canon.StrictDecode(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func authID(c *runner.Config) string {
	raw, _ := base64.StdEncoding.DecodeString(c.Authorization.Payload)
	var p evalauth.Payload
	_ = canon.StrictDecode(raw, &p)
	return p.AuthorizationID
}

// reSignWith builds a skrun-audience twin of the runner authorization with one deviation, signed by the real authorizer key.
func reSignWith(t *testing.T, k *testkit.Keys, c *runner.Config, mutate func(*evalauth.Payload)) dsse.Envelope {
	p := payloadOf(t, c)
	p.AuthorizationID, p.Audience = evalauth.NewID(), evalauth.AudienceSkrun
	mutate(&p)
	env, err := evalauth.Sign(k.Authorizer, p)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func reSign(t *testing.T, key ed25519.PrivateKey, c *runner.Config) dsse.Envelope {
	p := payloadOf(t, c)
	p.AuthorizationID, p.Audience = evalauth.NewID(), evalauth.AudienceSkrun
	env, err := evalauth.Sign(key, p)
	if err != nil {
		t.Fatal(err)
	}
	return env
}
