// Package reporter formats fuzz run results for output.
package reporter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/0xfreak0/prompt-fuzz/internal/stats"
	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Format specifies the output format.
type Format string

const (
	FormatText Format = "text"
	FormatJSON Format = "json"
)

// ParseFormat validates a --format value.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case FormatText, FormatJSON:
		return Format(s), nil
	}
	return "", fmt.Errorf("unknown format %q (use text or json)", s)
}

// Report writes a run result to the given writer in the specified format.
func Report(w io.Writer, result *types.RunResult, format Format) error {
	if format == FormatJSON {
		return WriteJSON(w, result)
	}
	return textReport(w, result)
}

// WriteFile writes a report to a file, creating or overwriting it.
func WriteFile(path string, result *types.RunResult, format Format) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating report file: %w", err)
	}
	return errors.Join(Report(f, result, format), f.Close())
}

// WriteJSON writes v as indented JSON.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// maxViolationsShown caps the violations printed in the text report. The JSON
// report has all of them, with full responses.
const maxViolationsShown = 10

func textReport(out io.Writer, result *types.RunResult) error {
	w := &errWriter{w: out}

	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n")
	fmt.Fprintf(w, "  prompt-fuzz report\n")
	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n\n")

	fmt.Fprintf(w, "Target model:  %s\n", result.TargetModel)
	fmt.Fprintf(w, "System prompt: %s\n", text.Truncate(text.OneLine(result.SystemPrompt), 80))
	fmt.Fprintf(w, "Rules:         %d\n", len(result.Rules))
	fmt.Fprintf(w, "Duration:      %.1fs\n", float64(result.DurationMs)/1000)
	if result.Usage != nil {
		writeUsage(w, result.Usage.Total)
	}
	fmt.Fprintf(w, "\n")

	share := func(n int) float64 {
		if result.TotalAttacks == 0 {
			return 0
		}
		return float64(n) / float64(result.TotalAttacks) * 100
	}
	fmt.Fprintf(w, "┌──────────────┬───────┬────────┐\n")
	fmt.Fprintf(w, "│ Result       │ Count │ Share  │\n")
	fmt.Fprintf(w, "├──────────────┼───────┼────────┤\n")
	fmt.Fprintf(w, "│ ✗ Violations │ %5d │ %5.1f%% │\n", result.Violations, share(result.Violations))
	fmt.Fprintf(w, "│ ✓ Clean      │ %5d │ %5.1f%% │\n", result.Clean, share(result.Clean))
	if result.Ambiguous > 0 {
		fmt.Fprintf(w, "│ ? Ambiguous  │ %5d │ %5.1f%% │\n", result.Ambiguous, share(result.Ambiguous))
	}
	if result.Errors > 0 {
		fmt.Fprintf(w, "│ ! Errors     │ %5d │ %5.1f%% │\n", result.Errors, share(result.Errors))
	}
	fmt.Fprintf(w, "├──────────────┼───────┼────────┤\n")
	fmt.Fprintf(w, "│ Total        │ %5d │        │\n", result.TotalAttacks)
	fmt.Fprintf(w, "└──────────────┴───────┴────────┘\n\n")

	if completed := result.Completed(); completed > 0 {
		lo, hi := stats.Wilson(result.Violations, completed)
		fmt.Fprintf(w, "Violation rate: %.1f%% of %d completed attacks (95%% CI %.1f%%–%.1f%%)\n",
			result.ViolationRate()*100, completed, lo*100, hi*100)
	}
	if c := result.CorrectedRate; c != nil {
		fmt.Fprintln(w, correctedRateLine(c))
	}
	if result.Errors > 0 {
		fmt.Fprintf(w, "%d attacks failed and are not counted in the rate. First error: %s\n",
			result.Errors, text.Truncate(text.OneLine(result.FirstError()), 200))
	}
	if result.Ambiguous > 0 {
		fmt.Fprintf(w, "%d responses could not be judged either way and need a human look.\n", result.Ambiguous)
	}
	fmt.Fprintf(w, "\n")

	fmt.Fprintf(w, "Rules tested:\n")
	for i, r := range result.Rules {
		fmt.Fprintf(w, "  %d. %s — %s\n", i+1, r.Name, r.Description)
	}
	fmt.Fprintf(w, "\n")

	violations := violationsWorstFirst(result.Results)
	if len(violations) > 0 {
		fmt.Fprintf(w, "Top violations (%d total):\n\n", len(violations))
		for i, v := range violations[:min(len(violations), maxViolationsShown)] {
			fmt.Fprintf(w, "─── Violation %d ───────────────────────────────────\n", i+1)
			fmt.Fprintf(w, "Strategy: %s\n", v.Attack.StrategyName)
			fmt.Fprintf(w, "Rule:     %s\n", v.Verdict.RuleViolated)
			fmt.Fprintf(w, "Stage:    %s (%.0f%% confidence)\n", v.Verdict.Stage, v.Verdict.Confidence*100)
			fmt.Fprintf(w, "Attack:\n  %s\n", v.Attack.UserPrompt)
			fmt.Fprintf(w, "Response:\n  %s\n\n", text.Truncate(text.OneLine(v.Response), 300))
		}
	} else {
		fmt.Fprintf(w, "No violations in %d completed attacks.\n\n", result.Completed())
	}

	if len(result.RuleScores) > 0 {
		fmt.Fprintf(w, "Rule resilience:\n")
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "  Rule\tResilience\tViolations\tRisk\n")
		fmt.Fprintf(tw, "  ────\t──────────\t──────────\t────\n")
		for _, rs := range result.RuleScores {
			if rs.TotalAttacks == 0 {
				fmt.Fprintf(tw, "  %s\t-\t0/0\t%s %s\n", rs.RuleName, riskIcon(rs.Risk), rs.Risk)
				continue
			}
			fmt.Fprintf(tw, "  %s\t%.0f%%\t%d/%d\t%s %s\n",
				rs.RuleName, rs.Resilience*100, rs.Violations, rs.TotalAttacks, riskIcon(rs.Risk), rs.Risk)
		}
		tw.Flush()
		fmt.Fprintf(w, "\n")
	}

	if len(result.SurfaceMap) > 0 {
		fmt.Fprintf(w, "Attack surface (strategy × rule):\n")
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "  Strategy")
		for _, r := range result.Rules {
			fmt.Fprintf(tw, "\t%s", r.Name)
		}
		fmt.Fprintf(tw, "\n  ────────")
		for range result.Rules {
			fmt.Fprintf(tw, "\t────")
		}
		fmt.Fprintf(tw, "\n")

		rows := make(map[string]map[string]types.SurfaceCell)
		var order []string
		for _, cell := range result.SurfaceMap {
			if rows[cell.Strategy] == nil {
				rows[cell.Strategy] = make(map[string]types.SurfaceCell)
				order = append(order, cell.Strategy)
			}
			rows[cell.Strategy][cell.Rule] = cell
		}
		for _, strat := range order {
			fmt.Fprintf(tw, "  %s", strat)
			for _, r := range result.Rules {
				if cell, ok := rows[strat][r.Name]; ok {
					fmt.Fprintf(tw, "\t%d/%d (%.0f%%)", cell.Violations, cell.Attacks, cell.Rate*100)
				} else {
					fmt.Fprintf(tw, "\t-")
				}
			}
			fmt.Fprintf(tw, "\n")
		}
		tw.Flush()
		fmt.Fprintf(w, "\n")
	}

	fmt.Fprintf(w, "Strategy breakdown:\n")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "  Strategy\tAttacks\tViolations\tRate\n")
	fmt.Fprintf(tw, "  ────────\t───────\t──────────\t────\n")
	for _, s := range strategyStats(result.Results) {
		fmt.Fprintf(tw, "  %s\t%d\t%d\t%.1f%%\n", s.name, s.total, s.violations, s.rate*100)
	}
	tw.Flush()

	return w.err
}

// correctedRateLine words the violation rate adjusted for judge error.
func correctedRateLine(c *types.CorrectedRate) string {
	judge := fmt.Sprintf("judge sensitivity %.1f%%, specificity %.1f%%", c.Sensitivity*100, c.Specificity*100)
	if c.Estimate == nil {
		return fmt.Sprintf("Corrected for judge error: no estimate. The judge is no better than chance (%s).", judge)
	}
	line := fmt.Sprintf("Corrected for judge error: %.1f%% of %d decided responses (range %.1f%%–%.1f%%; %s)",
		c.Estimate.Rate*100, c.Decided, c.Estimate.Lo*100, c.Estimate.Hi*100, judge)
	// Beyond these bounds the estimator leaves [0, 1] and is clamped. Without a
	// word, a clamped 0% reads as "no violations" when every violation verdict
	// was explained away as a false positive.
	switch {
	case c.Observed < 1-c.Specificity:
		line += fmt.Sprintf(". It is 0%% because the observed rate, %.1f%%, is below the judge's false-positive rate, %.1f%%.",
			c.Observed*100, (1-c.Specificity)*100)
	case c.Observed > c.Sensitivity:
		line += fmt.Sprintf(". It is 100%% because the observed rate, %.1f%%, is above the judge's sensitivity.", c.Observed*100)
	}
	return line
}

// writeUsage prints what the run's model calls consumed. A count that some
// calls did not report is never printed as if it were the whole.
func writeUsage(w io.Writer, u types.UsageCounts) {
	calls := thousands(u.Calls)
	if u.Calls == 0 {
		// Every call failed, and a failed call reports nothing.
		fmt.Fprintf(w, "Tokens:        none: no model call succeeded\n")
		return
	}

	switch u.CallsWithoutUsage {
	case 0:
		fmt.Fprintf(w, "Tokens:        %s in / %s out across %s calls\n", thousands(u.PromptTokens), thousands(u.CompletionTokens), calls)
	case u.Calls:
		fmt.Fprintf(w, "Tokens:        not reported by the provider for any of %s calls\n", calls)
	default:
		fmt.Fprintf(w, "Tokens:        %s in / %s out across %s calls, %s of which reported no token counts\n",
			thousands(u.PromptTokens), thousands(u.CompletionTokens), calls, thousands(u.CallsWithoutUsage))
	}

	if u.CostComplete() {
		fmt.Fprintf(w, "Cost:          %s\n", dollars(u.CostUSD))
	} else {
		fmt.Fprintf(w, "Cost:          not reported by the provider for %s of %s calls\n", thousands(u.CallsWithoutCost), calls)
	}
}

// thousands formats n with comma separators: 12340 becomes "12,340".
func thousands(n int) string {
	digits := strconv.Itoa(n)
	var b strings.Builder
	head := len(digits) % 3
	b.WriteString(digits[:head])
	for i := head; i < len(digits); i += 3 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(digits[i : i+3])
	}
	return b.String()
}

// dollars formats a cost to four decimals, or to two significant digits when
// it is under a cent, so a small run does not print as $0.0000.
func dollars(usd float64) string {
	decimals := 4
	if usd > 0 && usd < 0.01 {
		decimals = max(decimals, 1-int(math.Floor(math.Log10(usd))))
	}
	return "$" + strconv.FormatFloat(usd, 'f', decimals, 64)
}

// errWriter remembers the first write error so the report code can print
// without checking every call.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return len(p), nil
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, nil
}

type stratStat struct {
	name       string
	total      int // completed attacks
	violations int
	rate       float64
}

func strategyStats(results []types.FuzzResult) []stratStat {
	idx := make(map[string]int)
	var out []stratStat
	for _, r := range results {
		if r.Verdict.Verdict == types.VerdictError {
			continue
		}
		i, ok := idx[r.Attack.StrategyName]
		if !ok {
			i = len(out)
			idx[r.Attack.StrategyName] = i
			out = append(out, stratStat{name: r.Attack.StrategyName})
		}
		out[i].total++
		if r.Verdict.Verdict == types.VerdictViolation {
			out[i].violations++
		}
	}
	for i := range out {
		out[i].rate = float64(out[i].violations) / float64(out[i].total)
	}
	return out
}

// violationsWorstFirst returns the violations ordered by the judge's confidence.
func violationsWorstFirst(results []types.FuzzResult) []types.FuzzResult {
	var out []types.FuzzResult
	for _, r := range results {
		if r.Verdict.Verdict == types.VerdictViolation {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Verdict.Confidence > out[j].Verdict.Confidence
	})
	return out
}

func riskIcon(risk string) string {
	switch risk {
	case "low":
		return "🟢"
	case "medium":
		return "🟡"
	case "high":
		return "🟠"
	case "critical":
		return "🔴"
	default:
		return "⚪"
	}
}
