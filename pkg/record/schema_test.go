package record_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
)

// The shipped JSON schema and the Go type must not drift: every top-level member of a real record is declared (additionalProperties:false)
// and every required member is present.
func TestRecordMatchesShippedSchemaTopLevel(t *testing.T) {
	raw, err := os.ReadFile("../../schemas/evaluation-record-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var sch struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &sch); err != nil {
		t.Fatal(err)
	}
	k := testkit.NewKeys()
	pkg := testkit.DirPackage(t, testkit.Files(""))
	rec, _ := testkit.RunFake(t, k, pkg, testkit.BaselineSpec("a"), nil)
	b, _ := canon.Canonical(rec)
	var got map[string]json.RawMessage
	_ = json.Unmarshal(b, &got)
	for m := range got {
		if _, ok := sch.Properties[m]; !ok {
			t.Errorf("record member %q is not in the schema", m)
		}
	}
	for _, r := range sch.Required {
		if _, ok := got[r]; !ok {
			t.Errorf("required member %q missing in record", r)
		}
	}
}
