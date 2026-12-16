package sandbox_test

import (
	"strings"
	"testing"

	"github.com/domehahn/skeval/pkg/sandbox"
)

// skeval drives skrun only through the native evaluation mode, and says so.
func TestTheBridgeIsTheNativeEvaluationMode(t *testing.T) {
	if (&sandbox.Skrun{}).Bridge() != sandbox.BridgeNative || sandbox.BridgeNative != "skrun-evaluation-mode" {
		t.Fatalf("bridge %q", (&sandbox.Skrun{}).Bridge())
	}
}

// A job whose authorization pins no executable is refused even when skrun's receipt looks fine.
func TestAJobWithoutPinnedExecutablesIsRefused(t *testing.T) {
	e := newEnv(t)
	e.job.Grant.Executables = nil
	err := e.run(t, func(r *sandbox.SkReceipt) {}, false)
	if err == nil || !strings.Contains(err.Error(), "pins no executable") {
		t.Fatalf("err = %v", err)
	}
}
