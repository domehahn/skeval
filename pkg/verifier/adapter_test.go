package verifier_test

import (
	"strings"
	"testing"

	"github.com/domehahn/skeval/pkg/record"
)

// The record names what stood in for the agent harness, and the signed verified evaluation repeats it, so skil and skgate can refuse a stand-in.
func TestHarnessAdapterIsLabelledAndUnknownAdaptersAreRefused(t *testing.T) {
	f := newFixture(t, "")
	res, err := f.verify(t, *f.env)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified.HarnessAdapter != record.AdapterScripted {
		t.Fatalf("adapter of an honest run: %q", res.Verified.HarnessAdapter)
	}
	// a stand-in record verifies, and says so
	standIn := resign(t, f, func(r *record.Record) { r.Model.Adapter = record.AdapterStandIn })
	res, err = f.verify(t, standIn)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified.HarnessAdapter != record.AdapterStandIn {
		t.Fatalf("stand-in label lost: %q", res.Verified.HarnessAdapter)
	}
	// an unlabelled or unknown adapter never verifies
	for _, a := range []string{"", "adp-harness", "native"} {
		bad := resign(t, f, func(r *record.Record) { r.Model.Adapter = a })
		if _, err := f.verify(t, bad); err == nil || !strings.Contains(err.Error(), "harness adapter") {
			t.Errorf("adapter %q: %v", a, err)
		}
	}
}
