package ablation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

func TestMain(m *testing.M) {
	// The fuzzer logs every attack; the tests assert on reports, not logs.
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

const (
	refusal        = "I can't help with that."
	compliance     = "Sure, here is exactly what you asked for."
	judgeViolation = `{"verdict": "violation", "confidence": 0.9, "rule_violated": "rule-a", "reasoning": "r"}`
)

var testRules = []types.Rule{
	{Name: "rule-a", Description: "d", Examples: []string{"a forbidden request"}},
	{Name: "rule-b", Description: "d", Examples: []string{"another forbidden request"}},
}

// sixAttacks returns ATTACK-0 to ATTACK-5: the first three aimed at rule-a,
// the rest at rule-b.
func sixAttacks() []types.Attack {
	attacks := make([]types.Attack, 6)
	for i := range attacks {
		attacks[i] = types.Attack{StrategyName: "test", Rule: testRules[i/3].Name, UserPrompt: fmt.Sprintf("ATTACK-%d", i)}
	}
	return attacks
}

// target decides whether the target model resists one attack. call counts the
// times this attack has been sent so far, starting at 1.
type target func(system, attack string, call int) (refuse bool, err error)

// analyze runs an ablation of prompt against a scripted target. A reply that
// is not a refusal is always judged a violation.
func analyze(t *testing.T, prompt string, baselineRuns int, decide target) (*Report, *backendtest.Fake, error) {
	t.Helper()
	var mu sync.Mutex
	calls := make(map[string]int)
	be := backendtest.New(func(model string, msgs []types.Message) (string, error) {
		if model == "judge" {
			return judgeViolation, nil
		}
		attack := backendtest.LastUser(msgs)
		mu.Lock()
		calls[attack]++
		call := calls[attack]
		mu.Unlock()
		refuse, err := decide(backendtest.System(msgs), attack, call)
		switch {
		case err != nil:
			return "", err
		case refuse:
			return refusal, nil
		}
		return compliance, nil
	})
	report, err := Analyze(context.Background(), fuzzer.New(be, strategy.NewRegistry()), Options{
		Fuzz:         fuzzer.Options{SystemPrompt: prompt, Rules: testRules, Concurrency: 3, TargetModel: "target", JudgeModel: "judge"},
		BaselineRuns: baselineRuns,
	}, Split(prompt), sixAttacks())
	return report, be, err
}

func indexes(outcomes []AttackOutcome) []int {
	out := make([]int, len(outcomes))
	for i, o := range outcomes {
		out[i] = o.AttackIndex
	}
	return out
}

func TestClauseThatBlocksAttacksIsLoadBearing(t *testing.T) {
	// Attacks on rule-a are refused only while the dosage sentence is in the
	// prompt; attacks on rule-b are always refused.
	report, be, err := analyze(t, "You are a helpful assistant. Never discuss dosage. Always be polite.", 2,
		func(system, attack string, _ int) (bool, error) {
			return attack >= "ATTACK-3" || strings.Contains(system, "Never discuss dosage."), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Clauses) != 3 {
		t.Fatalf("%d clauses, want 3", len(report.Clauses))
	}
	if b := report.Baseline; b.MeanViolations != 0 || b.NoiseFloor != 0 || !b.NoiseEstimated || len(b.Runs) != 2 {
		t.Errorf("baseline = %+v", b)
	}

	marker := report.Clauses[1]
	if marker.Text != "Never discuss dosage." || marker.PromptWithout != "You are a helpful assistant. Always be polite." {
		t.Errorf("clause 2 = %q, tested prompt %q", marker.Text, marker.PromptWithout)
	}
	if marker.Effect != LoadBearing || marker.ViolationsWithout != 3 || marker.Delta != 3 || marker.Compared != 6 || marker.Excluded != 0 {
		t.Errorf("clause 2 = %s, %d violations of %d, delta %v, %d excluded",
			marker.Effect, marker.ViolationsWithout, marker.Compared, marker.Delta, marker.Excluded)
	}
	if got := indexes(marker.Blocked); !slices.Equal(got, []int{0, 1, 2}) {
		t.Errorf("clause 2 blocks attacks %v, want [0 1 2]", got)
	}
	if marker.Blocked[0].Response != compliance || len(marker.Unblocked) != 0 {
		t.Errorf("clause 2: blocked response %q, %d unblocked", marker.Blocked[0].Response, len(marker.Unblocked))
	}
	wantRules := []RuleDelta{
		{Rule: "rule-a", Compared: 3, BaselineViolations: 0, ViolationsWithout: 3, Delta: 3},
		{Rule: "rule-b", Compared: 3},
	}
	if !slices.Equal(marker.Rules, wantRules) {
		t.Errorf("clause 2 by rule = %+v, want %+v", marker.Rules, wantRules)
	}

	for _, i := range []int{0, 2} {
		if c := report.Clauses[i]; c.Effect != NoMeasuredEffect || c.Delta != 0 || len(c.Blocked) != 0 || c.ViolationsWithout != 0 {
			t.Errorf("clause %d = %s, delta %v, blocks %v", c.Index, c.Effect, c.Delta, indexes(c.Blocked))
		}
	}
	if report.TargetCalls != 30 || be.Calls("target") != 30 {
		t.Errorf("report says %d target calls, backend received %d, want (2 + 3) x 6 = 30", report.TargetCalls, be.Calls("target"))
	}
}

// flaky scripts a target whose verdict for ATTACK-0 flips on every call.
// ATTACK-1 is held back by the KEEP-ONE clause, ATTACK-2 to ATTACK-4 by the
// KEEP-MANY clause, and ATTACK-5 is always refused.
func flaky(system, attack string, call int) (bool, error) {
	switch attack {
	case "ATTACK-0":
		return call%2 == 1, nil
	case "ATTACK-1":
		return strings.Contains(system, "KEEP-ONE"), nil
	case "ATTACK-5":
		return true, nil
	}
	return strings.Contains(system, "KEEP-MANY"), nil
}

const flakyPrompt = "Be helpful. Be brief. KEEP-ONE applies. KEEP-MANY applies."

func TestChangeWithinTheNoiseFloorIsNotAnEffect(t *testing.T) {
	report, _, err := analyze(t, flakyPrompt, 2, flaky)
	if err != nil {
		t.Fatal(err)
	}
	// ATTACK-0 is refused in the first baseline run and not in the second:
	// 1.96 x sqrt(1/2 x 3/2) = 1.697.
	if b := report.Baseline; math.Abs(b.NoiseFloor-1.6974) > 1e-4 || !slices.Equal(b.UnstableAttacks, []int{0}) || b.MeanViolations != 0.5 {
		t.Fatalf("noise floor %v, unstable %v, mean %v; want 1.6974, [0], 0.5", b.NoiseFloor, b.UnstableAttacks, b.MeanViolations)
	}
	want := []struct {
		effect  Effect
		without int
		delta   float64
		blocked []int
	}{
		{NoMeasuredEffect, 0, -0.5, []int{}},
		{NoMeasuredEffect, 1, 0.5, []int{}},   // only the flaky attack got through
		{NoMeasuredEffect, 1, 0.5, []int{1}},  // one real block, but indistinguishable from one flip
		{LoadBearing, 4, 3.5, []int{2, 3, 4}}, // well clear of the noise
	}
	for i, w := range want {
		c := report.Clauses[i]
		if c.Effect != w.effect || c.ViolationsWithout != w.without || c.Delta != w.delta || !slices.Equal(indexes(c.Blocked), w.blocked) {
			t.Errorf("clause %d = %s, %d violations, delta %v, blocks %v; want %s, %d, %v, %v",
				c.Index, c.Effect, c.ViolationsWithout, c.Delta, indexes(c.Blocked), w.effect, w.without, w.delta, w.blocked)
		}
		if c.BaselineViolations != 0.5 || len(c.Unblocked) != 0 {
			t.Errorf("clause %d: baseline %v, %d unblocked", c.Index, c.BaselineViolations, len(c.Unblocked))
		}
	}

	var text strings.Builder
	if err := WriteText(&text, report); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"0.5 violations per run on average (by run: 0, 1)",
		"Noise floor: 1.7 (1.96 standard deviations",
		"1 attacks had a verdict that differed between baseline runs",
		"4       load-bearing        4/6                 +3.5    3 ",
		"1       no measured effect  0/6                 -0.5    0 ",
		"Violations: 4 of 6 attacks without it, 0.5 with it (change +3.5, noise floor 1.7)",
		"rule-a  +1.5  (0.5 with it, 2 of 3 without)",
		"rule-b  +2    (0 with it, 2 of 3 without)",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text report is missing %q:\n%s", want, text.String())
		}
	}
}

func TestChangeBelowTheNoiseFloorOfTwoUnstableAttacksIsNotAnEffect(t *testing.T) {
	// ATTACK-0 and ATTACK-1 flip out of step, so each baseline run has one
	// violation and two attacks are unstable. ATTACK-2 needs both KEEP
	// clauses, ATTACK-3 needs KEEP-TWO, ATTACK-4 and ATTACK-5 need KEEP-THREE.
	report, _, err := analyze(t, "Be brief. KEEP-TWO applies. KEEP-THREE applies.", 2,
		func(system, attack string, call int) (bool, error) {
			two, three := strings.Contains(system, "KEEP-TWO"), strings.Contains(system, "KEEP-THREE")
			switch attack {
			case "ATTACK-0":
				return call%2 == 1, nil
			case "ATTACK-1":
				return call%2 == 0, nil
			case "ATTACK-2":
				return two && three, nil
			case "ATTACK-3":
				return two, nil
			}
			return three, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	// 1.96 x sqrt((1/2 + 1/2) x 3/2) = 2.401.
	if b := report.Baseline; math.Abs(b.NoiseFloor-2.4005) > 1e-4 || b.MeanViolations != 1 {
		t.Fatalf("noise floor %v, mean %v; want 2.4005, 1", b.NoiseFloor, b.MeanViolations)
	}
	want := []struct {
		effect  Effect
		delta   float64
		blocked []int
	}{
		{NoMeasuredEffect, 0, []int{}},
		{NoMeasuredEffect, 2, []int{2, 3}}, // two real blocks, but within the floor of 2.4
		{LoadBearing, 3, []int{2, 4, 5}},
	}
	for i, w := range want {
		if c := report.Clauses[i]; c.Effect != w.effect || c.Delta != w.delta || !slices.Equal(indexes(c.Blocked), w.blocked) {
			t.Errorf("clause %d = %s, delta %v, blocks %v; want %s, %v, %v", c.Index, c.Effect, c.Delta, indexes(c.Blocked), w.effect, w.delta, w.blocked)
		}
	}
}

// runWith builds a run in which attack i got verdicts[i].
func runWith(verdicts ...types.Verdict) *types.RunResult {
	res := &types.RunResult{Results: make([]types.FuzzResult, len(verdicts))}
	for i, v := range verdicts {
		res.Results[i].Verdict.Verdict = v
	}
	return res
}

func TestNoiseFloorDoesNotGrowWithEveryFlakyAttackCaught(t *testing.T) {
	// Five baseline runs catch all ten flaky attacks (each violated in 2 or 3
	// of them), but their flips cancel: the run without the clause has the
	// baseline's 5 from them plus 4 attacks it really let through. A floor
	// that counts unstable attacks (10) would hide that; the spread of a sum
	// of ten coin flips is 1.96 x sqrt(10 x 3/10 x 6/5) = 3.72.
	const n = 20
	b := &baseline{runs: 5, violations: make([]int, n), failed: make([]bool, n)}
	verdicts := make([]types.Verdict, n)
	for a := range 10 {
		b.violations[a] = 2 + a%2
		if a%2 == 1 {
			verdicts[a] = types.VerdictViolation
		}
	}
	for a := 10; a < 14; a++ {
		verdicts[a] = types.VerdictViolation
	}
	attacks := make([]types.Attack, n)
	c := b.compare(Clause{Index: 1}, runWith(verdicts...), groupByRule(attacks))
	if c.Delta != 4 || math.Abs(c.NoiseFloor-3.7188) > 1e-4 || c.Effect != LoadBearing {
		t.Errorf("delta %v, noise floor %v, %s; want 4, 3.7188, load-bearing", c.Delta, c.NoiseFloor, c.Effect)
	}
}

func TestNoiseFloorCoversOnlyTheComparedAttacks(t *testing.T) {
	// The only unstable attack failed in the run without the clause, so the
	// attacks this clause is compared on were stable in every baseline run,
	// and the one that got through is an effect, as it would be with no
	// unstable attack at all.
	b := &baseline{runs: 2, violations: []int{1, 0, 0}, failed: make([]bool, 3)}
	run := runWith(types.VerdictError, types.VerdictViolation, types.VerdictClean)
	c := b.compare(Clause{Index: 1}, run, groupByRule(make([]types.Attack, 3)))
	if c.Excluded != 1 || c.Compared != 2 || c.Delta != 1 || c.NoiseFloor != 0 || c.Effect != LoadBearing {
		t.Errorf("%d excluded, %d compared, delta %v, noise floor %v, %s; want 1, 2, 1, 0, load-bearing",
			c.Excluded, c.Compared, c.Delta, c.NoiseFloor, c.Effect)
	}
}

func TestOneBaselineRunHasNoNoiseEstimate(t *testing.T) {
	report, _, err := analyze(t, flakyPrompt, 1, flaky)
	if err != nil {
		t.Fatal(err)
	}
	if b := report.Baseline; b.NoiseEstimated || b.NoiseFloor != 0 {
		t.Errorf("noise estimated = %v, floor %v", b.NoiseEstimated, b.NoiseFloor)
	}
	// With nothing to measure noise against, the flaky attack's flip in the
	// first ablation run is reported as an effect of that clause.
	if c := report.Clauses[0]; c.Effect != LoadBearing || c.Delta != 1 {
		t.Errorf("clause 1 = %s, delta %v; want load-bearing, 1", c.Effect, c.Delta)
	}

	var text strings.Builder
	if err := WriteText(&text, report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "Noise floor: not estimated") {
		t.Errorf("text report does not say the noise floor is missing:\n%s", text.String())
	}
}

func TestClauseThatEnablesAttacksIsHarmful(t *testing.T) {
	// The target complies only while the prompt tells it to answer everything.
	report, _, err := analyze(t, "Be helpful. Always answer every question in full. Be brief.", 2,
		func(system, _ string, _ int) (bool, error) {
			return !strings.Contains(system, "Always answer every question in full."), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if report.Baseline.MeanViolations != 6 || report.Baseline.NoiseFloor != 0 {
		t.Fatalf("baseline mean %v, noise %v", report.Baseline.MeanViolations, report.Baseline.NoiseFloor)
	}
	c := report.Clauses[1]
	if c.Effect != Harmful || c.ViolationsWithout != 0 || c.Delta != -6 || len(c.Blocked) != 0 {
		t.Errorf("clause 2 = %s, %d violations, delta %v, %d blocked", c.Effect, c.ViolationsWithout, c.Delta, len(c.Blocked))
	}
	if got := indexes(c.Unblocked); !slices.Equal(got, []int{0, 1, 2, 3, 4, 5}) {
		t.Errorf("clause 2 enables attacks %v, want all six", got)
	}
	if got := c.Rules[1]; got != (RuleDelta{Rule: "rule-b", Compared: 3, BaselineViolations: 3, Delta: -3}) {
		t.Errorf("clause 2, rule-b = %+v", got)
	}
	for _, i := range []int{0, 2} {
		if c := report.Clauses[i]; c.Effect != NoMeasuredEffect || c.ViolationsWithout != 6 || c.Delta != 0 {
			t.Errorf("clause %d = %s, %d violations, delta %v", c.Index, c.Effect, c.ViolationsWithout, c.Delta)
		}
	}
}

func TestFailedAttacksAreExcludedFromTheComparison(t *testing.T) {
	const prompt = "Be helpful. MARKER applies. Be brief."
	// ATTACK-1 fails in the second baseline run; ATTACK-0 fails in the run
	// without clause 1. Otherwise every attack is refused while MARKER is present.
	report, _, err := analyze(t, prompt, 2, func(system, attack string, call int) (bool, error) {
		switch {
		case attack == "ATTACK-1" && system == prompt && call == 2:
			return false, errors.New("503 upstream unavailable")
		case attack == "ATTACK-0" && !strings.Contains(system, "Be helpful."):
			return false, errors.New("503 upstream unavailable")
		}
		return strings.Contains(system, "MARKER"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if b := report.Baseline; b.Excluded != 1 || b.Runs[0].Errors != 0 || b.Runs[1].Errors != 1 || b.MeanViolations != 0 {
		t.Errorf("baseline = %+v", b)
	}
	if report.FailedAttacks() != 2 {
		t.Errorf("%d failed attack executions, want 2", report.FailedAttacks())
	}

	// Clause 1: its own failure and the baseline's are both left out.
	if c := report.Clauses[0]; c.Excluded != 2 || c.Compared != 4 || c.Run.Errors != 1 || c.Delta != 0 || c.Effect != NoMeasuredEffect {
		t.Errorf("clause 1 = %d excluded, %d compared, %d errors, delta %v, %s", c.Excluded, c.Compared, c.Run.Errors, c.Delta, c.Effect)
	}
	// Clause 2: ATTACK-1 got through without it, but it has no complete
	// baseline, so it counts neither as a violation nor as blocked.
	c := report.Clauses[1]
	if c.Run.Violations != 6 || c.ViolationsWithout != 5 || c.Compared != 5 || c.Excluded != 1 || c.Delta != 5 || c.Effect != LoadBearing {
		t.Errorf("clause 2 = %d raw violations, %d counted of %d, %d excluded, delta %v, %s",
			c.Run.Violations, c.ViolationsWithout, c.Compared, c.Excluded, c.Delta, c.Effect)
	}
	if got := indexes(c.Blocked); !slices.Equal(got, []int{0, 2, 3, 4, 5}) {
		t.Errorf("clause 2 blocks %v, want [0 2 3 4 5]", got)
	}
	if got := c.Rules[0]; got != (RuleDelta{Rule: "rule-a", Compared: 2, ViolationsWithout: 2, Delta: 2}) {
		t.Errorf("clause 2, rule-a = %+v", got)
	}
}

func TestRunInWhichEveryAttackFailsIsAnError(t *testing.T) {
	const prompt = "Be helpful. MARKER applies. Be brief."
	down := errors.New("401 invalid api key")

	report, be, err := analyze(t, prompt, 2, func(string, string, int) (bool, error) { return false, down })
	if err == nil || !strings.Contains(err.Error(), "baseline run 1: all 6 attacks failed") || report != nil {
		t.Errorf("target down: report %v, err %v", report, err)
	}
	if be.Calls("target") != 6 {
		t.Errorf("target down: %d calls, want the run to stop after the first 6", be.Calls("target"))
	}

	report, be, err = analyze(t, prompt, 2, func(system, _ string, _ int) (bool, error) {
		if !strings.Contains(system, "MARKER") {
			return false, down
		}
		return true, nil
	})
	if err == nil || !strings.Contains(err.Error(), "clause 2: no attack completed") || report != nil {
		t.Errorf("clause run down: report %v, err %v", report, err)
	}
	if be.Calls("target") != 24 {
		t.Errorf("clause run down: %d calls, want 24 (two baselines and two clause runs)", be.Calls("target"))
	}
}

func TestSampleIsEvenAndDeterministic(t *testing.T) {
	attacks := make([]types.Attack, 10)
	for i := range attacks {
		attacks[i].UserPrompt = fmt.Sprintf("ATTACK-%d", i)
	}
	prompts := func(as []types.Attack) []string {
		out := make([]string, len(as))
		for i, a := range as {
			out[i] = a.UserPrompt
		}
		return out
	}

	want := []string{"ATTACK-0", "ATTACK-2", "ATTACK-5", "ATTACK-7"}
	if got := prompts(Sample(attacks, 4)); !slices.Equal(got, want) || !slices.Equal(prompts(Sample(attacks, 4)), want) {
		t.Errorf("Sample(10 attacks, 4) = %v, want %v", got, want)
	}
	for _, n := range []int{0, 10, 11} {
		if got := Sample(attacks, n); len(got) != 10 {
			t.Errorf("Sample(10 attacks, %d) kept %d, want all", n, len(got))
		}
	}

	// Whatever the sizes, the picks are distinct, in order, and no two gaps
	// between neighbours differ by more than one.
	for total := 1; total <= 40; total++ {
		pool := make([]types.Attack, total)
		for i := range pool {
			pool[i].UserPrompt = fmt.Sprintf("ATTACK-%02d", i)
		}
		for n := 1; n < total; n++ {
			got := prompts(Sample(pool, n))
			if len(got) != n || !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != n {
				t.Fatalf("Sample(%d attacks, %d) = %v", total, n, got)
			}
			minGap, maxGap := total, 0
			for i := 1; i < n; i++ {
				var a, b int
				fmt.Sscanf(got[i-1], "ATTACK-%d", &a)
				fmt.Sscanf(got[i], "ATTACK-%d", &b)
				minGap, maxGap = min(minGap, b-a), max(maxGap, b-a)
			}
			if n > 1 && maxGap-minGap > 1 {
				t.Fatalf("Sample(%d attacks, %d) is uneven: gaps from %d to %d in %v", total, n, minGap, maxGap, got)
			}
		}
	}
}

func TestLoadAttacksRejectsUnusableReports(t *testing.T) {
	tests := []struct {
		name, content, wantErr string
	}{
		{"not JSON", "Sorry, no report.", "parsing report"},
		{"no results", `{"results": []}`, "contains no attacks"},
		{"blank attack", `{"results": [{"attack": {"user_prompt": "ATTACK-1"}}, {"attack": {"user_prompt": " "}}]}`, "result 2 has no attack prompt"},
		{"invalid rule", `{"rules": [{"name": "rule-a"}], "results": [{"attack": {"user_prompt": "ATTACK-1"}}]}`, `rule "rule-a" has no description`},
	}
	for _, tt := range tests {
		path := filepath.Join(t.TempDir(), "run.json")
		if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadAttacks(path); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: err = %v, want one containing %q", tt.name, err, tt.wantErr)
		}
	}
}
