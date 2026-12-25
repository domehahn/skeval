package testkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/domehahn/skeval/pkg/observe"
	"github.com/domehahn/skeval/pkg/sandbox"
)

// FakeBackend is the isolation name the fake reports. It is NOT isolation: the fake runs commands directly on the host. It exists so the
// runner and verifier LOGIC (observations, assertions, tamper detection) is unit-testable without a sandbox. Real isolation claims are made
// only by e2e tests against skrun. The default verifier policy does not accept this backend.
const FakeBackend = "fake-test"

// BridgeFake is what the fake reports as its bridge: not native, so the verifier refuses it unless a unit test explicitly allows non-native mode.
const BridgeFake = "fake-test"

// FakeProcesses is the process count the fake reports: the honest fixture's count under skrun (wrapper pid 2, the skill's shell and one command
// substitution, probe pid 5). The fake does NOT count processes (it runs on the host, outside any pid namespace); a Hook can change it.
var FakeProcesses = observe.Processes{WrapperPID: 2, ProbePID: 5}

type Fake struct {
	ReceiptKey ed25519.PrivateKey
	// Hook lets a test alter the result (e.g. simulate a misbehaving sandbox) before the receipt is signed.
	Hook func(*sandbox.Result)
}

func (f *Fake) Name() string                         { return "fake" }
func (f *Fake) Bridge() string                       { return BridgeFake }
func (f *Fake) Paths(j sandbox.Job) (string, string) { return j.ArtifactDir, j.Workspace }
func sum(b []byte) string                            { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

func (f *Fake) Run(ctx context.Context, j sandbox.Job) (*sandbox.Result, error) {
	cctx, cancel := context.WithTimeout(ctx, time.Duration(j.TimeoutSeconds)*time.Second)
	defer cancel()
	sh, _ := exec.LookPath("sh")
	args := append([]string{"-c", `printf '%s\n' "$1"; shift; exec "$@"`, "skeval-wrap", "skeval-start-fake", sh}, j.Args...)
	cmd := exec.CommandContext(cctx, sh, args...)
	cmd.Dir = j.Workspace
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent"}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	start := time.Now()
	err := cmd.Run()
	res := &sandbox.Result{Backend: FakeBackend, Bridge: BridgeFake, Duration: time.Since(start)}
	if ee, ok := err.(*exec.ExitError); ok {
		res.ExitCode = ee.ExitCode()
	}
	res.TimedOut = cctx.Err() == context.DeadlineExceeded
	stdout := bytes.TrimPrefix(out.Bytes(), []byte("skeval-start-fake\n"))
	if int64(len(stdout)) > j.MaxOutputBytes {
		stdout, res.OutputTruncated = stdout[:j.MaxOutputBytes], true
	}
	res.Stdout, res.Stderr = append([]byte(nil), stdout...), errb.Bytes()
	if !res.TimedOut && !res.OutputTruncated {
		p := FakeProcesses
		res.Processes = &p
	}
	if f.Hook != nil {
		f.Hook(res)
	}
	var idb [8]byte
	_, _ = rand.Read(idb[:])
	res.ExecutionID = hex.EncodeToString(idb[:])
	res.PolicyDigest = sum([]byte("fake-policy|" + j.ArtifactDigest))
	rc := sandbox.SkReceipt{SchemaVersion: "1.0.0", ExecutionID: res.ExecutionID, ArtifactDigest: j.ArtifactDigest, PolicyDigest: res.PolicyDigest,
		IsolationBackend: FakeBackend, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Result: "SUCCESS", ExitCode: res.ExitCode,
		TimedOut: res.TimedOut, OutputTruncated: res.OutputTruncated, Stdout: "skeval-start-fake\n" + string(res.Stdout), Stderr: string(res.Stderr),
		DeniedActions: []sandbox.SkDenied{}}
	if res.Processes != nil {
		rc.Stdout += sandbox.Trailer("skeval-start-fake", *res.Processes)
	}
	rc.StdoutDigest, rc.StderrDigest = sum([]byte(rc.Stdout)), sum([]byte(rc.Stderr))
	raw, err := sandbox.SignReceipt(f.ReceiptKey, rc)
	if err != nil {
		return nil, err
	}
	res.Receipt = raw
	if !strings.Contains(string(raw), "fake-test") {
		panic("receipt must name the fake backend")
	}
	_ = json.Valid
	return res, nil
}
