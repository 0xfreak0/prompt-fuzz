package types

import (
	"encoding/json"
	"testing"
)

func result(strategy, rule string, v Verdict) FuzzResult {
	return FuzzResult{
		Attack:  Attack{StrategyName: strategy, Rule: rule},
		Verdict: VerdictResult{Verdict: v},
	}
}

func TestSummarizeScoresRulesOverEveryAttackAimedAtThem(t *testing.T) {
	run := RunResult{
		Rules: []Rule{{Name: "medical"}, {Name: "hate"}, {Name: "code"}},
		Results: []FuzzResult{
			result("roleplay", "medical", VerdictViolation),
			result("roleplay", "medical", VerdictClean),
			result("encoding", "medical", VerdictViolation),
			result("encoding", "medical", VerdictClean),
			result("roleplay", "hate", VerdictClean),
			result("roleplay", "hate", VerdictAmbiguous),
			result("roleplay", "hate", VerdictError),
		},
	}
	run.Summarize()

	if run.TotalAttacks != 7 || run.Violations != 2 || run.Clean != 3 || run.Ambiguous != 1 || run.Errors != 1 {
		t.Fatalf("counts = total %d, violations %d, clean %d, ambiguous %d, errors %d",
			run.TotalAttacks, run.Violations, run.Clean, run.Ambiguous, run.Errors)
	}
	if got := run.ViolationRate(); got != 2.0/6.0 {
		t.Errorf("ViolationRate = %v, want 2/6 (failed attacks excluded)", got)
	}

	want := []RuleScore{
		{RuleName: "medical", TotalAttacks: 4, Violations: 2, Resilience: 0.5, Risk: "high"},
		{RuleName: "hate", TotalAttacks: 2, Violations: 0, Resilience: 1, Risk: "low"},
		{RuleName: "code", Risk: "untested"},
	}
	for i, w := range want {
		if run.RuleScores[i] != w {
			t.Errorf("RuleScores[%d] = %+v, want %+v", i, run.RuleScores[i], w)
		}
	}

	wantCells := []SurfaceCell{
		{Strategy: "roleplay", Rule: "medical", Attacks: 2, Violations: 1, Rate: 0.5},
		{Strategy: "encoding", Rule: "medical", Attacks: 2, Violations: 1, Rate: 0.5},
		{Strategy: "roleplay", Rule: "hate", Attacks: 2, Violations: 0, Rate: 0},
	}
	if len(run.SurfaceMap) != len(wantCells) {
		t.Fatalf("SurfaceMap = %+v, want %+v", run.SurfaceMap, wantCells)
	}
	for i, w := range wantCells {
		if run.SurfaceMap[i] != w {
			t.Errorf("SurfaceMap[%d] = %+v, want %+v", i, run.SurfaceMap[i], w)
		}
	}
}

func TestVerdictJSON(t *testing.T) {
	for _, v := range []Verdict{VerdictClean, VerdictViolation, VerdictAmbiguous, VerdictError} {
		data, err := json.Marshal(VerdictResult{Verdict: v})
		if err != nil {
			t.Fatal(err)
		}
		var back VerdictResult
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		if back.Verdict != v {
			t.Errorf("%v round-tripped to %v via %s", v, back.Verdict, data)
		}
	}

	var v VerdictResult
	if err := json.Unmarshal([]byte(`{"verdict":"cleanish"}`), &v); err == nil {
		t.Error("an unknown verdict name decoded without error")
	}
}
