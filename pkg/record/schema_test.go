package record_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/domehahn/skeval/internal/testkit"
	"github.com/domehahn/skeval/pkg/canon"
	"github.com/domehahn/skeval/pkg/runner"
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

// An adp-harness record (agent cases, pinned driver) fits the shipped schema: the driver member and the agent values of the model and isolation enums.
func TestAgentRecordMatchesShippedSchema(t *testing.T) {
	raw, err := os.ReadFile("../../schemas/evaluation-record-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	type prop struct {
		Enum       []string                   `json:"enum"`
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	var sch prop
	if err := json.Unmarshal(raw, &sch); err != nil {
		t.Fatal(err)
	}
	sub := func(p prop, name string) prop {
		var out prop
		if err := json.Unmarshal(p.Properties[name], &out); err != nil {
			t.Fatalf("schema member %s: %v", name, err)
		}
		return out
	}
	inEnum := func(p prop, v string) bool {
		for _, e := range p.Enum {
			if e == v {
				return true
			}
		}
		return false
	}
	k := testkit.NewKeys()
	s := testkit.HappyAgentSpec("a")
	pkg := testkit.DirPackage(t, testkit.Files(""))
	cfg := testkit.AgentConfig(t, k, pkg, s, testkit.MintAuth(t, k, pkg, s, testkit.ProviderAuth(5)), nil)
	rec, _, err := runner.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := canon.Canonical(rec)
	var got struct {
		Harness map[string]json.RawMessage `json:"harness"`
	}
	_ = json.Unmarshal(b, &got)
	h := sub(sch, "harness")
	for m := range got.Harness {
		if _, ok := h.Properties[m]; !ok {
			t.Errorf("harness member %q is not in the schema", m)
		}
	}
	var drv map[string]json.RawMessage
	_ = json.Unmarshal(got.Harness["driver"], &drv)
	d := sub(h, "driver")
	for _, r := range d.Required {
		if _, ok := drv[r]; !ok {
			t.Errorf("driver member %q missing", r)
		}
	}
	model, iso := sub(sch, "model"), sub(sch, "isolation")
	if !inEnum(sub(model, "adapter"), rec.Model.Adapter) || !inEnum(sub(model, "mode"), rec.Model.Mode) {
		t.Errorf("model adapter/mode %q/%q not in the schema", rec.Model.Adapter, rec.Model.Mode)
	}
	if !inEnum(sub(iso, "bridge"), rec.Isolation.Bridge) || !inEnum(sub(iso, "network_mode"), rec.Isolation.NetworkMode) || !inEnum(sub(iso, "stub_model_endpoint"), rec.Isolation.StubModel) {
		t.Errorf("isolation %+v not in the schema", rec.Isolation)
	}
}
