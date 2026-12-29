package expr

import (
	"encoding/json"
	"os"
	"testing"
)

// The same vectors are checked by tests/test_policies.py against the Python implementation.
func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../policies/conformance/expressions.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name string
		Expr map[string]any
		Data map[string]any
		Want string
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			if err := Validate(v.Expr); err != nil {
				t.Fatal(err)
			}
			got, err := Evaluate(v.Expr, v.Data)
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != v.Want {
				t.Errorf("got %s, want %s", got, v.Want)
			}
		})
	}
}

func TestMalformedExpressionIsAnError(t *testing.T) {
	for _, e := range []map[string]any{{}, {"path": "a"}, {"path": "a", "equals": 1}, {"path": "a", "eq": 1, "ne": 2}, {"all": []any{}}, {"not": []any{}}, {"any": []any{"x"}}} {
		if Validate(e) == nil {
			t.Errorf("%v was accepted", e)
		}
	}
}
