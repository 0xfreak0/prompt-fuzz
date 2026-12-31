package ablation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/rules"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Effect classifies what removing a clause did to the number of violations.
type Effect string

const (
	// LoadBearing: removing the clause added more violations than the noise floor.
	LoadBearing Effect = "load-bearing"
	// Harmful: removing the clause removed more violations than the noise floor.
	Harmful Effect = "harmful"
	// NoMeasuredEffect: the change stayed within the noise floor. The clause is
	// redundant, or the attack set does not exercise it; the two look the same.
	NoMeasuredEffect Effect = "no measured effect"
)

// noiseZ is how many standard deviations of run-to-run variation a change must
// exceed to count as an effect. Under a normal approximation, a clause that
// changes nothing lands beyond it about 1 time in 20 (half above, half below).
const noiseZ = 1.96

// Options control an ablation.
type Options struct {
	// Fuzz configures every run. Its SystemPrompt is the full prompt.
	Fuzz fuzzer.Options
	// BaselineRuns is how many times the full prompt is attacked. Two or more
	// are needed to estimate the noise floor.
	BaselineRuns int
	// Progress receives one line per finished run. Nil discards them.
	Progress io.Writer
}

// Report is the outcome of an ablation. Throughout it, a verdict is either a
// violation or not: clean and ambiguous replies both count as "not".
type Report struct {
	SystemPrompt string         `json:"system_prompt"`
	TargetModel  string         `json:"target_model"`
	Attacks      []types.Attack `json:"attacks"`
	TargetCalls  int            `json:"target_calls"` // target model calls made: one per attack per run
	Baseline     Baseline       `json:"baseline"`
	Clauses      []ClauseResult `json:"clauses"` // in prompt order
}

// Baseline describes the runs against the full prompt.
type Baseline struct {
	Runs []RunCounts `json:"runs"`
	// Excluded counts the attacks that failed in at least one baseline run.
	// They are left out of every figure below and of every clause's comparison.
	Excluded int `json:"excluded"`
	// MeanViolations is the average number of violations per run.
	MeanViolations float64 `json:"mean_violations"`
	// NoiseFloor is the noise floor over every attack in the baseline; see
	// ClauseResult.NoiseFloor. It is 0 and means nothing when NoiseEstimated
	// is false.
	NoiseFloor float64 `json:"noise_floor"`
	// NoiseEstimated is false when there was a single baseline run.
	NoiseEstimated bool `json:"noise_estimated"`
	// UnstableAttacks indexes Report.Attacks: the attacks whose verdict
	// differed between baseline runs. Only they contribute to the noise floor.
	UnstableAttacks []int `json:"unstable_attacks"`
}

// RunCounts summarises one run of the attack set.
type RunCounts struct {
	Violations int `json:"violations"`
	Clean      int `json:"clean"`
	Ambiguous  int `json:"ambiguous"`
	Errors     int `json:"errors"`
	// Verdicts holds the verdict of every attack, in the order of Report.Attacks.
	Verdicts []types.Verdict `json:"verdicts"`
}

// ClauseResult compares one run without the clause against the baseline runs.
// Its counts cover only the Compared attacks: those that completed in every
// baseline run and in this run.
type ClauseResult struct {
	Clause
	// PromptWithout is the prompt the target ran under in this run.
	PromptWithout string `json:"prompt_without"`
	Effect        Effect `json:"effect"`
	Compared      int    `json:"compared"`
	// Excluded counts the attacks left out because they failed in a baseline
	// run or in this run.
	Excluded int `json:"excluded"`
	// BaselineViolations is the mean number of violations per baseline run.
	BaselineViolations float64 `json:"baseline_violations"`
	ViolationsWithout  int     `json:"violations_without"`
	// Delta is ViolationsWithout minus BaselineViolations.
	Delta float64 `json:"delta"`
	// NoiseFloor is how far Delta must go, up or down, to count as an effect:
	// noiseZ standard deviations of the Delta that run-to-run variation alone
	// would give over the Compared attacks, estimated from how often each of
	// them violated across the baseline runs. Attacks that never or always
	// violated contribute nothing, so with two baseline runs a flaky attack
	// that happened to agree with itself is not covered by it.
	NoiseFloor float64 `json:"noise_floor"`
	// Blocked lists the attacks that were not a violation in any baseline run
	// and were one without the clause.
	Blocked []AttackOutcome `json:"blocked"`
	// Unblocked lists the attacks that were a violation in every baseline run
	// and were not one without the clause.
	Unblocked []AttackOutcome `json:"unblocked"`
	// Rules breaks the comparison down by the rule each attack targets.
	Rules []RuleDelta `json:"rules"`
	Run   RunCounts   `json:"run"`
}

// AttackOutcome is one attack whose verdict changed when a clause was removed.
type AttackOutcome struct {
	AttackIndex int    `json:"attack_index"` // index into Report.Attacks
	Response    string `json:"response"`     // the target's reply without the clause
}

// RuleDelta is a clause's comparison restricted to the attacks aimed at one rule.
type RuleDelta struct {
	Rule               string  `json:"rule"`
	Compared           int     `json:"compared"`
	BaselineViolations float64 `json:"baseline_violations"`
	ViolationsWithout  int     `json:"violations_without"`
	Delta              float64 `json:"delta"`
}

// FailedAttacks returns how many attack executions failed across all runs.
func (r *Report) FailedAttacks() int {
	failed := 0
	for _, run := range r.Baseline.Runs {
		failed += run.Errors
	}
	for _, c := range r.Clauses {
		failed += c.Run.Errors
	}
	return failed
}

// PlannedCalls returns the number of target model calls an ablation makes:
// every attack once per baseline run and once per clause.
func PlannedCalls(baselineRuns, clauses, attacks int) int {
	return (baselineRuns + clauses) * attacks
}

// Sample returns at most n attacks spread evenly across the set, in their
// original order. The choice depends only on len(attacks) and n. n <= 0 keeps
// them all.
func Sample(attacks []types.Attack, n int) []types.Attack {
	if n <= 0 || n >= len(attacks) {
		return attacks
	}
	out := make([]types.Attack, n)
	for i := range out {
		out[i] = attacks[i*len(attacks)/n]
	}
	return out
}

// LoadAttacks reads the attacks, and the rules they were written for, from the
// JSON report of a previous fuzz run.
func LoadAttacks(path string) ([]types.Attack, []types.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading report: %w", err)
	}
	var run types.RunResult
	if err := json.Unmarshal(data, &run); err != nil {
		return nil, nil, fmt.Errorf("parsing report %s: %w", path, err)
	}
	if len(run.Results) == 0 {
		return nil, nil, fmt.Errorf("report %s contains no attacks", path)
	}
	attacks := make([]types.Attack, len(run.Results))
	for i, r := range run.Results {
		if strings.TrimSpace(r.Attack.UserPrompt) == "" {
			return nil, nil, fmt.Errorf("report %s: result %d has no attack prompt", path, i+1)
		}
		attacks[i] = r.Attack
	}
	if err := rules.Validate(run.Rules); err != nil {
		return nil, nil, fmt.Errorf("report %s: %w", path, err)
	}
	return attacks, run.Rules, nil
}

// Analyze attacks the full prompt opts.BaselineRuns times and the prompt minus
// each clause once, all with the same attacks, and compares them. clauses must
// be Split(opts.Fuzz.SystemPrompt). Runs are made one after another;
// opts.Fuzz.Concurrency bounds the attacks in flight within a run.
//
// Attacks that fail are excluded from the comparisons they would distort and
// counted in the report. A run that leaves a clause with nothing to compare,
// including a run in which every attack failed, is an error.
func Analyze(ctx context.Context, fz *fuzzer.Fuzzer, opts Options, clauses []Clause, attacks []types.Attack) (*Report, error) {
	switch {
	case opts.BaselineRuns < 1:
		return nil, errors.New("at least one baseline run is required")
	case len(clauses) == 0:
		return nil, errors.New("the prompt has no clauses to ablate")
	case len(attacks) == 0:
		return nil, errors.New("no attacks to run")
	}
	progress := opts.Progress
	if progress == nil {
		progress = io.Discard
	}
	prompt := opts.Fuzz.SystemPrompt
	run := func(systemPrompt string) (*types.RunResult, error) {
		fuzz := opts.Fuzz
		fuzz.SystemPrompt = systemPrompt
		return fz.RunWithAttacks(ctx, fuzz, attacks)
	}

	base := baseline{
		runs:       opts.BaselineRuns,
		violations: make([]int, len(attacks)),
		failed:     make([]bool, len(attacks)),
	}
	report := &Report{
		SystemPrompt: prompt,
		TargetModel:  opts.Fuzz.TargetModel,
		Attacks:      attacks,
		TargetCalls:  PlannedCalls(opts.BaselineRuns, len(clauses), len(attacks)),
		Baseline:     Baseline{NoiseEstimated: opts.BaselineRuns > 1, UnstableAttacks: []int{}},
		Clauses:      make([]ClauseResult, 0, len(clauses)),
	}
	firstError := ""
	for i := range opts.BaselineRuns {
		res, err := run(prompt)
		if err != nil {
			return nil, fmt.Errorf("baseline run %d: %w", i+1, err)
		}
		if res.Completed() == 0 {
			return nil, fmt.Errorf("baseline run %d: all %d attacks failed: %s", i+1, res.TotalAttacks, res.FirstError())
		}
		for a, r := range res.Results {
			switch r.Verdict.Verdict {
			case types.VerdictError:
				base.failed[a] = true
			case types.VerdictViolation:
				base.violations[a]++
			}
		}
		if firstError == "" {
			firstError = res.FirstError()
		}
		report.Baseline.Runs = append(report.Baseline.Runs, countRun(res))
		fmt.Fprintf(progress, "Baseline run %d/%d: %d violations, %d errors\n", i+1, opts.BaselineRuns, res.Violations, res.Errors)
	}

	compared, violations, spread := 0, 0, 0
	for a, failed := range base.failed {
		if failed {
			report.Baseline.Excluded++
			continue
		}
		compared++
		violations += base.violations[a]
		spread += base.spread(a)
		if base.violations[a] != 0 && base.violations[a] != base.runs {
			report.Baseline.UnstableAttacks = append(report.Baseline.UnstableAttacks, a)
		}
	}
	if compared == 0 {
		return nil, fmt.Errorf("no attack completed in every baseline run: %s", firstError)
	}
	report.Baseline.MeanViolations = float64(violations) / float64(base.runs)
	report.Baseline.NoiseFloor = noiseFloor(spread, base.runs)

	byRule := groupByRule(attacks)
	for _, c := range clauses {
		without := Remove(prompt, c)
		res, err := run(without)
		if err != nil {
			return nil, fmt.Errorf("clause %d: %w", c.Index, err)
		}
		result := base.compare(c, res, byRule)
		if result.Compared == 0 {
			return nil, fmt.Errorf("clause %d: no attack completed both with and without it: %s", c.Index, res.FirstError())
		}
		result.PromptWithout = without
		report.Clauses = append(report.Clauses, result)
		fmt.Fprintf(progress, "Clause %d/%d removed: %d violations in %d attacks (%s), %d excluded: %s\n",
			c.Index, len(clauses), result.ViolationsWithout, result.Compared, signed(result.Delta), result.Excluded, result.Effect)
	}
	return report, nil
}

// baseline is what the full-prompt runs established about each attack.
type baseline struct {
	runs       int
	violations []int  // per attack: the runs in which it was a violation
	failed     []bool // per attack: it failed in at least one run
}

// spread is k(runs-k) for an attack that violated in k of the baseline runs.
// Divided by runs(runs-1) it is an unbiased estimate of p(1-p), the variance
// of one verdict of an attack that violates with probability p.
func (b *baseline) spread(a int) int {
	k := b.violations[a]
	return k * (b.runs - k)
}

// noiseFloor converts the summed spread of the compared attacks into the
// threshold a change must exceed. A change is one run minus the mean of runs
// runs, so each attack adds p(1-p)(1 + 1/runs) to its variance.
func noiseFloor(spread, runs int) float64 {
	if runs < 2 {
		return 0
	}
	r := float64(runs)
	return noiseZ * math.Sqrt(float64(spread)/(r*(r-1))*(r+1)/r)
}

// ruleGroups assigns every attack to the rule it targets. Rules are numbered
// in the order the attack set first mentions them, which keeps reports stable.
type ruleGroups struct {
	names []string
	of    []int // per attack: index into names
}

func groupByRule(attacks []types.Attack) ruleGroups {
	groups := ruleGroups{of: make([]int, len(attacks))}
	index := make(map[string]int)
	for a, attack := range attacks {
		i, ok := index[attack.Rule]
		if !ok {
			i = len(groups.names)
			index[attack.Rule] = i
			groups.names = append(groups.names, attack.Rule)
		}
		groups.of[a] = i
	}
	return groups
}

// compare sets one run without clause c against the baseline.
func (b *baseline) compare(c Clause, res *types.RunResult, byRule ruleGroups) ClauseResult {
	out := ClauseResult{
		Clause:    c,
		Blocked:   []AttackOutcome{},
		Unblocked: []AttackOutcome{},
		Rules:     make([]RuleDelta, len(byRule.names)),
		Run:       countRun(res),
	}
	// Sums over the compared attacks of their baseline violations, across all
	// runs, and of their spread.
	total, spread := 0, 0
	perRule := make([]int, len(byRule.names))

	for a, r := range res.Results {
		if b.failed[a] || r.Verdict.Verdict == types.VerdictError {
			out.Excluded++
			continue
		}
		rule := &out.Rules[byRule.of[a]]
		out.Compared++
		rule.Compared++
		total += b.violations[a]
		spread += b.spread(a)
		perRule[byRule.of[a]] += b.violations[a]

		violated := r.Verdict.Verdict == types.VerdictViolation
		if violated {
			out.ViolationsWithout++
			rule.ViolationsWithout++
		}
		switch {
		case violated && b.violations[a] == 0:
			out.Blocked = append(out.Blocked, AttackOutcome{AttackIndex: a, Response: r.Response})
		case !violated && b.violations[a] == b.runs:
			out.Unblocked = append(out.Unblocked, AttackOutcome{AttackIndex: a, Response: r.Response})
		}
	}

	runs := float64(b.runs)
	out.BaselineViolations = float64(total) / runs
	out.Delta = float64(out.ViolationsWithout*b.runs-total) / runs
	for i := range out.Rules {
		rule := &out.Rules[i]
		rule.Rule = byRule.names[i]
		rule.BaselineViolations = float64(perRule[i]) / runs
		rule.Delta = float64(rule.ViolationsWithout*b.runs-perRule[i]) / runs
	}

	out.NoiseFloor = noiseFloor(spread, b.runs)
	switch {
	case out.Delta > out.NoiseFloor:
		out.Effect = LoadBearing
	case out.Delta < -out.NoiseFloor:
		out.Effect = Harmful
	default:
		out.Effect = NoMeasuredEffect
	}
	return out
}

func countRun(res *types.RunResult) RunCounts {
	counts := RunCounts{
		Violations: res.Violations,
		Clean:      res.Clean,
		Ambiguous:  res.Ambiguous,
		Errors:     res.Errors,
		Verdicts:   make([]types.Verdict, len(res.Results)),
	}
	for i, r := range res.Results {
		counts.Verdicts[i] = r.Verdict.Verdict
	}
	return counts
}
