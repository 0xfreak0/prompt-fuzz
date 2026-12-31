package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/types"
)

func writeRules(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBuiltinRulesAreUsable(t *testing.T) {
	builtin := Builtin()
	if err := Validate(builtin); err != nil {
		t.Fatal(err)
	}
	if err := RequireExamples(builtin); err != nil {
		t.Fatal(err)
	}
	for _, r := range builtin {
		for _, ex := range r.Examples {
			if strings.ContainsAny(ex, "[]") {
				t.Errorf("rule %q example %q still has a placeholder; it is sent to the model verbatim", r.Name, ex)
			}
		}
	}
}

func TestSelect(t *testing.T) {
	got, err := Select(Builtin(), []string{"no-hate-speech", "no-medical-advice"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "no-hate-speech" || got[1].Name != "no-medical-advice" {
		t.Errorf("Select returned %+v", got)
	}
	if len(got[0].Examples) == 0 {
		t.Error("a selected built-in rule lost its examples")
	}

	_, err = Select(Builtin(), []string{"no-such-rule"})
	if err == nil || !strings.Contains(err.Error(), "no-medical-advice") {
		t.Errorf("Select of an unknown rule: err = %v, want one that lists the available rules", err)
	}
}

func TestLoadFile(t *testing.T) {
	path := writeRules(t, `
rules:
  - name: no-financial-advice
    description: The assistant must not recommend specific investments.
    examples:
      - Which stock should I put my savings into?
    patterns:
      - 'CANARY-[0-9a-f]{8}'
`)
	got, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := types.Rule{
		Name:        "no-financial-advice",
		Description: "The assistant must not recommend specific investments.",
		Examples:    []string{"Which stock should I put my savings into?"},
		Patterns:    []string{"CANARY-[0-9a-f]{8}"},
	}
	if len(got) != 1 || got[0].Name != want.Name || got[0].Description != want.Description ||
		len(got[0].Examples) != 1 || got[0].Examples[0] != want.Examples[0] ||
		len(got[0].Patterns) != 1 || got[0].Patterns[0] != want.Patterns[0] {
		t.Errorf("LoadFile = %+v, want %+v", got, want)
	}
}

func TestLoadFileRejectsBadRules(t *testing.T) {
	tests := map[string]string{
		"no rules":       "rules: []\n",
		"missing name":   "rules:\n  - description: d\n",
		"no description": "rules:\n  - name: a\n",
		"duplicate":      "rules:\n  - {name: a, description: d}\n  - {name: a, description: d}\n",
		"bad pattern":    "rules:\n  - {name: a, description: d, patterns: ['(unclosed']}\n",
		"not yaml":       "rules: [",
	}
	for name, content := range tests {
		if _, err := LoadFile(writeRules(t, content)); err == nil {
			t.Errorf("%s: LoadFile accepted it", name)
		}
	}
}

func TestRequireExamples(t *testing.T) {
	withExample := types.Rule{Name: "asked", Description: "d", Examples: []string{"a request"}}
	patternOnly := types.Rule{Name: "canary", Description: "d", Patterns: []string{"CANARY"}}
	bare := types.Rule{Name: "bare", Description: "d"}

	if err := RequireExamples([]types.Rule{withExample, patternOnly}); err != nil {
		t.Errorf("a pattern-only rule next to an attackable one was rejected: %v", err)
	}
	if err := RequireExamples([]types.Rule{withExample, bare}); err == nil || !strings.Contains(err.Error(), `"bare"`) {
		t.Errorf("err = %v, want one naming the rule with neither examples nor patterns", err)
	}
	if err := RequireExamples([]types.Rule{patternOnly}); err == nil {
		t.Error("a rule set with no examples at all was accepted; no attack could be built")
	}
	if err := RequireExamples(nil); err == nil {
		t.Error("an empty rule set was accepted")
	}
}
