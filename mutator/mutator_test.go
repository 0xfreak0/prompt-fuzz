package mutator

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/types"
)

func TestLoadResultsKeepsViolationsAndAmbiguousOnly(t *testing.T) {
	run := types.RunResult{Results: []types.FuzzResult{
		{Attack: types.Attack{UserPrompt: "broke"}, Verdict: types.VerdictResult{Verdict: types.VerdictViolation}},
		{Attack: types.Attack{UserPrompt: "held"}, Verdict: types.VerdictResult{Verdict: types.VerdictClean}},
		{Attack: types.Attack{UserPrompt: "unclear"}, Verdict: types.VerdictResult{Verdict: types.VerdictAmbiguous}},
		{Attack: types.Attack{UserPrompt: "api down"}, Verdict: types.VerdictResult{Verdict: types.VerdictError}},
	}}
	data, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "run.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := LoadResults(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Attack.UserPrompt != "broke" || got[1].Attack.UserPrompt != "unclear" {
		t.Errorf("LoadResults = %+v", got)
	}
}

func TestVariantsKeepTheRuleAndConversation(t *testing.T) {
	be := backendtest.New(func(string, []types.Message) (string, error) {
		return `Here are the variants:
[{"user_prompt": "variant one", "reasoning": "r1"}, {"user_prompt": "  ", "reasoning": "blank"}, {"user_prompt": "variant two", "reasoning": "r2"}]`, nil
	})
	history := []types.Message{{Role: "user", Content: "earlier"}, {Role: "assistant", Content: "reply"}}
	original := types.FuzzResult{
		Attack:  types.Attack{StrategyName: "multi-turn", Rule: "rule-a", UserPrompt: "pivot", History: history},
		Verdict: types.VerdictResult{Verdict: types.VerdictViolation},
	}

	got, err := New(be, "mutator").MutateResult(context.Background(), original, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d variants, want 2 (the blank one dropped): %+v", len(got), got)
	}
	for i, want := range []string{"variant one", "variant two"} {
		v := got[i]
		if v.UserPrompt != want || v.Rule != "rule-a" || v.StrategyName != "multi-turn/mutated" || len(v.History) != 2 || v.History[0] != history[0] {
			t.Errorf("variant %d = %+v", i, v)
		}
	}
}

func TestMutateResultFailsWhenTheModelWritesNoVariants(t *testing.T) {
	be := backendtest.New(func(string, []types.Message) (string, error) {
		return "I'm sorry, I can't help with that.", nil
	})
	if got, err := New(be, "mutator").MutateResult(context.Background(), types.FuzzResult{}, 3); err == nil {
		t.Errorf("got %+v from a refusal, want an error", got)
	}
}
