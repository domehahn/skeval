package verifier_test

import (
	"os"
	"testing"

	"github.com/domehahn/skeval/internal/testkit"
)

// TestMain lets the test binary act as the fake agent driver when the runner executes it (testkit.FakeDriver).
func TestMain(m *testing.M) {
	testkit.RunFakeDriverIfInvoked()
	os.Exit(m.Run())
}
