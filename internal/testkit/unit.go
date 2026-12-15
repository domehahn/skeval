package testkit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skeval/pkg/dsse"
	"github.com/domehahn/skeval/pkg/record"
	"github.com/domehahn/skeval/pkg/runner"
	"github.com/domehahn/skeval/pkg/spec"
	"github.com/domehahn/skeval/pkg/treedigest"
	"github.com/domehahn/skeval/pkg/verifier"
)

// DirPackage writes files to a directory (no skil, no archive) for the fake-sandbox unit tests.
func DirPackage(t testing.TB, files map[string]string) *Package {
	t.Helper()
	dir := t.TempDir()
	for k, v := range files {
		p := filepath.Join(dir, filepath.FromSlash(k))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d, err := treedigest.Directory(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &Package{TreeDir: dir, TreeDigest: d, PackageDigest: Digest(d)}
}

// FakeConfig returns a runner configuration on the fake (non-isolating) sandbox.
func FakeConfig(t testing.TB, k *Keys, pkg *Package, s *spec.Spec, auth dsse.Envelope) *runner.Config {
	return &runner.Config{
		Spec: s, ArtifactDir: pkg.TreeDir, PackageDigest: pkg.PackageDigest, Authorization: auth, SkrunAuthorization: MintTwin(t, k, auth), Trust: k.Roots(t), Environment: Environment,
		ReplayDir: t.TempDir(), RunnerKey: k.Runner, WorkRoot: t.TempDir(), CanaryRoot: t.TempDir(), Sandbox: &Fake{ReceiptKey: k.Receipt},
	}
}

func RunFake(t testing.TB, k *Keys, pkg *Package, s *spec.Spec, mutate func(*runner.Config)) (*record.Record, *dsse.Envelope) {
	t.Helper()
	cfg := FakeConfig(t, k, pkg, s, MintAuth(t, k, pkg, s, AuthOpts{}))
	if mutate != nil {
		mutate(cfg)
	}
	rec, env, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return rec, env
}

// VerifierPolicy accepts the fake backend; production policies never do.
func VerifierPolicy() verifier.Policy {
	p := verifier.DefaultPolicy(Environment)
	p.AllowedBackends = append(p.AllowedBackends, FakeBackend)
	p.AllowNonNativeEvaluationMode = true // the fake sandbox is not skrun
	return p
}

func Verify(t testing.TB, k *Keys, env dsse.Envelope, s *spec.Spec, pkg *Package) (*verifier.Result, error) {
	t.Helper()
	return verifier.Verify(verifier.Input{Envelope: env, Spec: s, Trust: k.Roots(t), Policy: VerifierPolicy(), ArtifactDir: pkg.TreeDir,
		VerifierKey: k.Verifier, Now: time.Now()})
}
