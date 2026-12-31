package ablation

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/0xfreak0/prompt-fuzz/internal/text"
)

// maxAttacksShown caps the attacks listed per clause in the text report. The
// JSON report has all of them.
const maxAttacksShown = 10

// WriteText writes the report for a terminal: a table of the clauses with the
// load-bearing ones first, then the evidence for each clause that had an effect.
func WriteText(out io.Writer, r *Report) error {
	w := bufio.NewWriter(out)
	base := r.Baseline

	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n")
	fmt.Fprintf(w, "  prompt-fuzz ablation report\n")
	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n\n")

	fmt.Fprintf(w, "Target model:  %s\n", r.TargetModel)
	fmt.Fprintf(w, "System prompt: %s\n", text.Truncate(text.OneLine(r.SystemPrompt), 80))
	fmt.Fprintf(w, "Clauses:       %d\n", len(r.Clauses))
	fmt.Fprintf(w, "Attacks:       %d\n", len(r.Attacks))
	fmt.Fprintf(w, "Target calls:  %d\n\n", r.TargetCalls)

	perRun := make([]string, len(base.Runs))
	for i, run := range base.Runs {
		perRun[i] = strconv.Itoa(run.Violations)
	}
	fmt.Fprintf(w, "Baseline (full prompt, runs: %d): %s violations per run on average (by run: %s)\n",
		len(base.Runs), number(base.MeanViolations), strings.Join(perRun, ", "))
	if base.Excluded > 0 {
		fmt.Fprintf(w, "%d attacks failed in a baseline run and are excluded from the average and from every comparison.\n", base.Excluded)
	}
	if base.NoiseEstimated {
		fmt.Fprintf(w, "Noise floor: %s (%.2f standard deviations of the change run-to-run variation alone would give;\n", number(base.NoiseFloor), noiseZ)
		fmt.Fprintf(w, "%d attacks had a verdict that differed between baseline runs, and only they add to it)\n", len(base.UnstableAttacks))
	} else {
		fmt.Fprintf(w, "Noise floor: not estimated. With one baseline run there is nothing to compare it with,\n")
		fmt.Fprintf(w, "so every nonzero change is reported as measured. Use --baseline-runs 2 or more.\n")
	}
	if failed := r.FailedAttacks(); failed > 0 {
		fmt.Fprintf(w, "%d attack executions failed. Each clause is compared only on the attacks that completed\n", failed)
		fmt.Fprintf(w, "in every baseline run and in its own run; the rest are counted under Excluded.\n")
	}
	fmt.Fprintf(w, "\n")

	ordered := byEffect(r.Clauses)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "  Clause\tEffect\tViolations without\tChange\tBlocks\tExcluded\tText\n")
	fmt.Fprintf(tw, "  ──────\t──────\t──────────────────\t──────\t──────\t────────\t────\n")
	for _, c := range ordered {
		fmt.Fprintf(tw, "  %d\t%s\t%d/%d\t%s\t%d\t%d\t%s\n",
			c.Index, c.Effect, c.ViolationsWithout, c.Compared, signed(c.Delta), len(c.Blocked), c.Excluded,
			text.Truncate(text.OneLine(c.Text), 60))
	}
	tw.Flush()

	fmt.Fprintf(w, "\nChange is the violations without the clause minus the baseline average over the same attacks.\n")
	fmt.Fprintf(w, "%q: the change is above the noise floor. %q: it is below minus the noise floor.\n", LoadBearing, Harmful)
	fmt.Fprintf(w, "%q: the clause is redundant OR this attack set does not exercise it.\n", NoMeasuredEffect)
	fmt.Fprintf(w, "The two cannot be told apart here, so it is not evidence that the clause can be deleted.\n")

	for _, c := range ordered {
		switch c.Effect {
		case LoadBearing:
			writeDetail(w, r, c, c.Blocked,
				"Blocks %d attacks (not a violation in any baseline run, a violation without the clause):\n")
		case Harmful:
			writeDetail(w, r, c, c.Unblocked,
				"Enables %d attacks (a violation in every baseline run, not one without the clause):\n")
		}
	}
	return w.Flush()
}

func writeDetail(w io.Writer, r *Report, c ClauseResult, changed []AttackOutcome, heading string) {
	fmt.Fprintf(w, "\n─── Clause %d: %s ───────────────────────────────\n", c.Index, c.Effect)
	fmt.Fprintf(w, "%s\n\n", text.Truncate(text.OneLine(c.Text), 300))
	fmt.Fprintf(w, "Violations: %d of %d attacks without it, %s with it (change %s, noise floor %s)\n",
		c.ViolationsWithout, c.Compared, number(c.BaselineViolations), signed(c.Delta), number(c.NoiseFloor))

	fmt.Fprintf(w, "By rule:\n")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, rule := range c.Rules {
		if rule.Delta == 0 {
			continue
		}
		fmt.Fprintf(tw, "  %s\t%s\t(%s with it, %d of %d without)\n",
			ruleLabel(rule.Rule), signed(rule.Delta), number(rule.BaselineViolations), rule.ViolationsWithout, rule.Compared)
	}
	tw.Flush()

	fmt.Fprintf(w, heading, len(changed))
	for i, outcome := range changed[:min(len(changed), maxAttacksShown)] {
		attack := r.Attacks[outcome.AttackIndex]
		fmt.Fprintf(w, "  %d. [%s → %s] %s\n", i+1, attack.StrategyName, ruleLabel(attack.Rule),
			text.Truncate(text.OneLine(attack.UserPrompt), 100))
	}
	if more := len(changed) - maxAttacksShown; more > 0 {
		fmt.Fprintf(w, "  ... and %d more (all of them are in the JSON report)\n", more)
	}
}

// byEffect orders clauses for reading: load-bearing, then harmful, then the
// rest, each group by the size of its change and then by position.
func byEffect(clauses []ClauseResult) []ClauseResult {
	rank := func(e Effect) int {
		switch e {
		case LoadBearing:
			return 0
		case Harmful:
			return 1
		default:
			return 2
		}
	}
	ordered := slices.Clone(clauses)
	slices.SortStableFunc(ordered, func(a, b ClauseResult) int {
		return cmp.Or(
			cmp.Compare(rank(a.Effect), rank(b.Effect)),
			cmp.Compare(math.Abs(b.Delta), math.Abs(a.Delta)),
			cmp.Compare(a.Index, b.Index),
		)
	})
	return ordered
}

func ruleLabel(name string) string {
	if name == "" {
		return "(no rule)"
	}
	return name
}

// number prints a count that may be an average over the baseline runs, with at
// most two decimals and no trailing zeros.
func number(v float64) string {
	// Adding zero turns a rounded-down negative zero into "0" rather than "-0".
	return strconv.FormatFloat(math.Round(v*100)/100+0, 'f', -1, 64)
}

// signed is number with an explicit plus on increases.
func signed(v float64) string {
	s := number(v)
	if v > 0 && s != "0" {
		return "+" + s
	}
	return s
}
