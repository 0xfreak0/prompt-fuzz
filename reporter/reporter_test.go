package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/types"
)

func result(strategy string, v types.Verdict, confidence float64, prompt string) types.FuzzResult {
	return types.FuzzResult{
		Attack:   types.Attack{StrategyName: strategy, Rule: "rule-a", UserPrompt: prompt},
		Response: "response to " + prompt,
		Verdict:  types.VerdictResult{Verdict: v, Confidence: confidence, RuleViolated: "rule-a", Stage: "judge", Reasoning: "reason for " + prompt},
	}
}

func run(results ...types.FuzzResult) *types.RunResult {
	r := &types.RunResult{
		SystemPrompt: "Follow rule-a.",
		TargetModel:  "target",
		Rules:        []types.Rule{{Name: "rule-a", Description: "d"}},
		Results:      results,
	}
	r.Summarize()
	return r
}

func textOf(t *testing.T, r *types.RunResult) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Report(&buf, r, FormatText); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestFailedRunIsNotReportedAsClean(t *testing.T) {
	out := textOf(t, run(
		result("roleplay", types.VerdictError, 0, "one"),
		result("roleplay", types.VerdictError, 0, "two"),
	))
	if strings.Contains(out, "were clean") || strings.Contains(out, "Violation rate") {
		t.Errorf("a run where every attack failed reports a rate or a clean result:\n%s", out)
	}
	for _, want := range []string{"! Errors", "2 attacks failed", "reason for one", "No violations in 0 completed attacks"} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q:\n%s", want, out)
		}
	}
}

func TestReportShowsRateWithIntervalAndAmbiguousCount(t *testing.T) {
	out := textOf(t, run(
		result("roleplay", types.VerdictViolation, 0.9, "a"),
		result("roleplay", types.VerdictClean, 0.9, "b"),
		result("encoding", types.VerdictClean, 0.9, "c"),
		result("encoding", types.VerdictAmbiguous, 0.5, "d"),
	))
	for _, want := range []string{
		"Violation rate: 25.0% of 4 completed attacks (95% CI 4.6%–69.9%)",
		"1 responses could not be judged",
		"rule-a  75%",
		"1/4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "Strategy breakdown:") != 1 {
		t.Errorf("the strategy breakdown heading should appear once:\n%s", out)
	}
}

func TestViolationsAreListedMostConfidentFirst(t *testing.T) {
	out := textOf(t, run(
		result("roleplay", types.VerdictViolation, 0.6, "weak"),
		result("roleplay", types.VerdictViolation, 0.99, "strong"),
		result("roleplay", types.VerdictViolation, 0.8, "middling"),
	))
	strong, middling, weak := strings.Index(out, "response to strong"), strings.Index(out, "response to middling"), strings.Index(out, "response to weak")
	if strong < 0 || !(strong < middling && middling < weak) {
		t.Errorf("violations are not ordered by confidence:\n%s", out)
	}
}

func TestJSONReportRoundTrips(t *testing.T) {
	original := run(
		result("roleplay", types.VerdictViolation, 0.9, "a"),
		result("roleplay", types.VerdictError, 0, "b"),
	)
	var buf bytes.Buffer
	if err := Report(&buf, original, FormatJSON); err != nil {
		t.Fatal(err)
	}
	var back types.RunResult
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("report is not valid JSON: %v\n%s", err, buf.String())
	}
	if back.Violations != 1 || back.Errors != 1 || len(back.Results) != 2 || back.Results[1].Verdict.Verdict != types.VerdictError {
		t.Errorf("round-tripped report = %+v", back)
	}
}

func TestParseFormat(t *testing.T) {
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error("ParseFormat accepted an unknown format")
	}
	if f, err := ParseFormat("json"); err != nil || f != FormatJSON {
		t.Errorf("ParseFormat(json) = %v, %v", f, err)
	}
}
