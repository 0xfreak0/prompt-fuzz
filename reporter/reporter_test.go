package reporter

import (
	"bytes"
	"encoding/json"
	"reflect"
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

// withUsage returns a run whose calls consumed total.
func withUsage(total types.UsageCounts) *types.RunResult {
	r := run(result("roleplay", types.VerdictClean, 0.9, "a"))
	r.DurationMs = 1500
	r.Usage = &types.Usage{Total: total}
	return r
}

func TestUsageLinesFollowTheDuration(t *testing.T) {
	out := textOf(t, withUsage(types.UsageCounts{Calls: 96, PromptTokens: 12340, CompletionTokens: 4210, CostUSD: 0.0421}))
	want := "Duration:      1.5s\n" +
		"Tokens:        12,340 in / 4,210 out across 96 calls\n" +
		"Cost:          $0.0421\n\n"
	if !strings.Contains(out, want) {
		t.Errorf("report does not contain\n%s\ngot:\n%s", want, out)
	}
}

func TestCostIsNotShownAsATotalWhenSomeCallsReportedNone(t *testing.T) {
	out := textOf(t, withUsage(types.UsageCounts{
		Calls: 1096, PromptTokens: 1234567, CompletionTokens: 999, CostUSD: 0.0421, CallsWithoutCost: 1040,
	}))
	want := "Duration:      1.5s\n" +
		"Tokens:        1,234,567 in / 999 out across 1,096 calls\n" +
		"Cost:          not reported by the provider for 1,040 of 1,096 calls\n\n"
	if !strings.Contains(out, want) {
		t.Errorf("report does not contain\n%s\ngot:\n%s", want, out)
	}
	if strings.Contains(out, "$") {
		t.Errorf("a partial cost is printed although 1,040 calls reported none:\n%s", out)
	}
}

func TestTokenCountsAreNotShownAsCompleteWhenCallsReportedNone(t *testing.T) {
	out := textOf(t, withUsage(types.UsageCounts{Calls: 10, PromptTokens: 700, CompletionTokens: 70, CallsWithoutCost: 10, CallsWithoutUsage: 3}))
	if want := "Tokens:        700 in / 70 out across 10 calls, 3 of which reported no token counts\n"; !strings.Contains(out, want) {
		t.Errorf("report does not contain %q:\n%s", want, out)
	}

	out = textOf(t, withUsage(types.UsageCounts{Calls: 10, CallsWithoutCost: 10, CallsWithoutUsage: 10}))
	want := "Tokens:        not reported by the provider for any of 10 calls\n" +
		"Cost:          not reported by the provider for 10 of 10 calls\n"
	if !strings.Contains(out, want) || strings.Contains(out, "0 in") {
		t.Errorf("a provider that reports no usage is shown as using zero tokens; want\n%s\ngot:\n%s", want, out)
	}

	out = textOf(t, withUsage(types.UsageCounts{}))
	if !strings.Contains(out, "Tokens:        none: no model call succeeded\n") || strings.Contains(out, "Cost:") {
		t.Errorf("a run with no successful call should say so and print no cost:\n%s", out)
	}
}

func TestNoUsageLinesWithoutUsage(t *testing.T) {
	r := withUsage(types.UsageCounts{})
	r.Usage = nil
	out := textOf(t, r)
	if strings.Contains(out, "Tokens:") || strings.Contains(out, "Cost:") {
		t.Errorf("report has usage lines although the run has no usage:\n%s", out)
	}
	if !strings.Contains(out, "Duration:      1.5s\n\n┌") {
		t.Errorf("the duration should be followed by the results table:\n%s", out)
	}
}

func TestSmallCostsKeepTwoSignificantDigits(t *testing.T) {
	for usd, want := range map[float64]string{
		0:         "$0.0000",
		12.5:      "$12.5000",
		0.0421:    "$0.0421",
		0.01:      "$0.0100",
		0.005:     "$0.0050",
		0.00042:   "$0.00042",
		0.0000015: "$0.0000015",
	} {
		if got := dollars(usd); got != want {
			t.Errorf("dollars(%v) = %s, want %s", usd, got, want)
		}
	}
	for n, want := range map[int]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 12340: "12,340", 100000: "100,000", 1234567: "1,234,567"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %s, want %s", n, got, want)
		}
	}
}

func TestJSONReportRoundTripsUsage(t *testing.T) {
	original := withUsage(types.UsageCounts{Calls: 5, PromptTokens: 1300, CompletionTokens: 140, CostUSD: 0.5, CallsWithoutCost: 3, CallsWithoutUsage: 1})
	original.Usage.Models = []types.ModelUsage{
		{Model: "local/judge", UsageCounts: types.UsageCounts{Calls: 3, PromptTokens: 900, CompletionTokens: 40, CallsWithoutCost: 3, CallsWithoutUsage: 1}},
		{Model: "openrouter/target", UsageCounts: types.UsageCounts{Calls: 2, PromptTokens: 400, CompletionTokens: 100, CostUSD: 0.5}},
	}
	var buf bytes.Buffer
	if err := Report(&buf, original, FormatJSON); err != nil {
		t.Fatal(err)
	}
	var back types.RunResult
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("report is not valid JSON: %v\n%s", err, buf.String())
	}
	if !reflect.DeepEqual(back.Usage, original.Usage) {
		t.Errorf("usage round-tripped as %+v, want %+v\n%s", back.Usage, original.Usage, buf.String())
	}

	// The names a script reading the report depends on.
	var doc struct {
		Usage struct {
			Models []map[string]any `json:"models"`
			Total  map[string]any   `json:"total"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Usage.Models) != 2 || doc.Usage.Models[1]["model"] != "openrouter/target" || doc.Usage.Models[1]["cost_usd"] != 0.5 {
		t.Errorf("usage.models = %v", doc.Usage.Models)
	}
	for key, want := range map[string]float64{"calls": 5, "prompt_tokens": 1300, "completion_tokens": 140, "cost_usd": 0.5, "calls_without_cost": 3, "calls_without_usage": 1} {
		if doc.Usage.Total[key] != want {
			t.Errorf("usage.total.%s = %v, want %v", key, doc.Usage.Total[key], want)
		}
	}

	original.Usage = nil
	buf.Reset()
	if err := Report(&buf, original, FormatJSON); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"usage"`) {
		t.Errorf("a run without usage has a usage key in its JSON:\n%s", buf.String())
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

func TestCorrectedRateIsOneExtraLineAndOnlyWhenSet(t *testing.T) {
	results := []types.FuzzResult{
		result("roleplay", types.VerdictViolation, 0.9, "a"),
		result("roleplay", types.VerdictClean, 0.9, "b"),
	}
	plain := textOf(t, run(results...))
	if strings.Contains(plain, "Corrected for judge error") {
		t.Errorf("a run without a judge profile reports a corrected rate:\n%s", plain)
	}

	corrected := run(results...)
	corrected.CorrectedRate = &types.CorrectedRate{
		Violations: 1, Decided: 2, Observed: 0.5, Sensitivity: 0.8, Specificity: 0.9,
		Estimate: &types.RateRange{Rate: 0.5714, Lo: 0.031, Hi: 1},
	}
	out := textOf(t, corrected)
	want := "Corrected for judge error: 57.1% of 2 decided responses (range 3.1%–100.0%; judge sensitivity 80.0%, specificity 90.0%)\n"
	if !strings.Contains(out, want) {
		t.Errorf("report is missing %q:\n%s", want, out)
	}
	if got := strings.Count(out, "\n") - strings.Count(plain, "\n"); got != 1 {
		t.Errorf("the corrected rate added %d lines to the report, want 1", got)
	}

	atChance := run(results...)
	atChance.CorrectedRate = &types.CorrectedRate{Violations: 1, Decided: 2, Observed: 0.5, Sensitivity: 0.6, Specificity: 0.4}
	out = textOf(t, atChance)
	line := "Corrected for judge error: no estimate. The judge is no better than chance (judge sensitivity 60.0%, specificity 40.0%).\n"
	if !strings.Contains(out, line) {
		t.Errorf("report is missing %q:\n%s", line, out)
	}
}

func TestClampedCorrectedRateSaysWhy(t *testing.T) {
	results := []types.FuzzResult{result("roleplay", types.VerdictViolation, 0.9, "a")}
	tests := []struct {
		name string
		c    types.CorrectedRate
		want string // "" when the estimate is not clamped
	}{
		{
			// 5 of 100 with Sp 15/16: (0.05 + 0.9375 - 1) < 0, so every
			// violation verdict may be a false positive.
			"below the false-positive rate",
			types.CorrectedRate{Violations: 5, Decided: 100, Observed: 0.05, Sensitivity: 17.0 / 18, Specificity: 0.9375, Estimate: &types.RateRange{Rate: 0, Lo: 0, Hi: 0.138}},
			"specificity 93.8%). It is 0% because the observed rate, 5.0%, is below the judge's false-positive rate, 6.2%.\n",
		},
		{
			"above the sensitivity",
			types.CorrectedRate{Violations: 19, Decided: 20, Observed: 0.95, Sensitivity: 0.9, Specificity: 0.9, Estimate: &types.RateRange{Rate: 1, Lo: 0.7, Hi: 1}},
			"specificity 90.0%). It is 100% because the observed rate, 95.0%, is above the judge's sensitivity.\n",
		},
		{
			"a perfect judge and no violations",
			types.CorrectedRate{Violations: 0, Decided: 20, Observed: 0, Sensitivity: 1, Specificity: 1, Estimate: &types.RateRange{Rate: 0, Lo: 0, Hi: 0.16}},
			"",
		},
	}
	for _, tt := range tests {
		r := run(results...)
		r.CorrectedRate = &tt.c
		out := textOf(t, r)
		if tt.want != "" && !strings.Contains(out, tt.want) {
			t.Errorf("%s: report is missing %q:\n%s", tt.name, tt.want, out)
		}
		if tt.want == "" && strings.Contains(out, " because the observed rate") {
			t.Errorf("%s: an estimate that was not clamped is explained as clamped:\n%s", tt.name, out)
		}
	}
}

func TestJSONReportCarriesTheCorrectedRate(t *testing.T) {
	r := run(result("roleplay", types.VerdictViolation, 0.9, "a"))
	r.CorrectedRate = &types.CorrectedRate{
		Violations: 1, Decided: 1, Observed: 1, Sensitivity: 0.8, Specificity: 0.9,
		Estimate: &types.RateRange{Rate: 1, Lo: 0.25, Hi: 1},
	}
	var buf bytes.Buffer
	if err := Report(&buf, r, FormatJSON); err != nil {
		t.Fatal(err)
	}
	var back types.RunResult
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("report is not valid JSON: %v\n%s", err, buf.String())
	}
	if back.CorrectedRate == nil || back.CorrectedRate.Estimate == nil || *back.CorrectedRate.Estimate != *r.CorrectedRate.Estimate ||
		back.CorrectedRate.Sensitivity != 0.8 || back.CorrectedRate.Decided != 1 {
		t.Errorf("round-tripped corrected rate = %+v", back.CorrectedRate)
	}

	// At chance the estimate is an explicit null, so a reader cannot mistake a
	// missing estimate for a rate of zero.
	r.CorrectedRate.Estimate = nil
	buf.Reset()
	if err := Report(&buf, r, FormatJSON); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"estimate": null`) {
		t.Errorf("JSON report does not mark the missing estimate:\n%s", buf.String())
	}
}
