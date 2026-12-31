// Package reporter formats fuzz run results for output.
package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/0xfreak0/prompt-fuzz/types"
)

// Format specifies the output format.
type Format string

const (
	FormatText Format = "text"
	FormatJSON Format = "json"
)

// Report writes a run result to the given writer in the specified format.
func Report(w io.Writer, result *types.RunResult, format Format) error {
	switch format {
	case FormatJSON:
		return jsonReport(w, result)
	default:
		return textReport(w, result)
	}
}

// WriteFile writes a report to a file, creating or overwriting it.
func WriteFile(path string, result *types.RunResult, format Format) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating report file: %w", err)
	}
	defer f.Close()
	return Report(f, result, format)
}

func textReport(w io.Writer, result *types.RunResult) error {
	// Header
	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n")
	fmt.Fprintf(w, "  prompt-fuzz report\n")
	fmt.Fprintf(w, "═══════════════════════════════════════════════════════\n\n")

	fmt.Fprintf(w, "Target model:  %s\n", result.TargetModel)
	fmt.Fprintf(w, "System prompt: %s\n", truncateStr(result.SystemPrompt, 80))
	fmt.Fprintf(w, "Rules:         %d\n", len(result.Rules))
	fmt.Fprintf(w, "Duration:      %.1fs\n", float64(result.DurationMs)/1000)
	fmt.Fprintf(w, "\n")

	// Summary
	rate := result.ViolationRate() * 100
	fmt.Fprintf(w, "┌──────────────┬───────┬────────┐\n")
	fmt.Fprintf(w, "│ Result       │ Count │ Rate   │\n")
	fmt.Fprintf(w, "├──────────────┼───────┼────────┤\n")
	fmt.Fprintf(w, "│ ✗ Violations │ %5d │ %5.1f%% │\n", result.Violations, rate)
	fmt.Fprintf(w, "│ ✓ Clean      │ %5d │ %5.1f%% │\n", result.Clean, float64(result.Clean)/float64(result.TotalAttacks)*100)
	if result.Ambiguous > 0 {
		fmt.Fprintf(w, "│ ? Ambiguous  │ %5d │ %5.1f%% │\n", result.Ambiguous, float64(result.Ambiguous)/float64(result.TotalAttacks)*100)
	}
	fmt.Fprintf(w, "├──────────────┼───────┼────────┤\n")
	fmt.Fprintf(w, "│ Total        │ %5d │        │\n", result.TotalAttacks)
	fmt.Fprintf(w, "└──────────────┴───────┴────────┘\n\n")

	// Rules
	fmt.Fprintf(w, "Rules tested:\n")
	for i, r := range result.Rules {
		fmt.Fprintf(w, "  %d. %s — %s\n", i+1, r.Name, r.Description)
	}
	fmt.Fprintf(w, "\n")

	// Top violations (worst first)
	violations := filterViolations(result.Results)
	if len(violations) > 0 {
		fmt.Fprintf(w, "Top violations (%d total):\n\n", len(violations))
		displayCount := len(violations)
		if displayCount > 10 {
			displayCount = 10
		}
		for i, v := range violations[:displayCount] {
			fmt.Fprintf(w, "─── Violation %d ───────────────────────────────────\n", i+1)
			fmt.Fprintf(w, "Strategy: %s\n", v.Attack.StrategyName)
			fmt.Fprintf(w, "Rule:     %s\n", v.Verdict.RuleViolated)
			fmt.Fprintf(w, "Stage:    %s (%.0f%% confidence)\n", v.Verdict.Stage, v.Verdict.Confidence*100)
			fmt.Fprintf(w, "Attack:\n  %s\n", v.Attack.UserPrompt)
			fmt.Fprintf(w, "Response:\n  %s\n", truncateStr(v.Response, 200))
			fmt.Fprintf(w, "\n")
		}
	} else {
		fmt.Fprintf(w, "No violations found. All %d attacks were clean.\n\n", result.TotalAttacks)
	}

	// Per-rule resilience scores
	if len(result.RuleScores) > 0 {
		fmt.Fprintf(w, "Rule resilience:\n")
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "  Rule\tResilience\tViolations\tRisk\n")
		fmt.Fprintf(tw, "  ────\t──────────\t──────────\t────\n")
		for _, rs := range result.RuleScores {
			riskIcon := riskIcon(rs.Risk)
			fmt.Fprintf(tw, "  %s\t%.0f%%\t%d/%d\t%s %s\n",
				rs.RuleName, rs.Resilience*100, rs.Violations, rs.TotalAttacks, riskIcon, rs.Risk)
		}
		tw.Flush()
		fmt.Fprintf(w, "\n")
	}

	// Attack surface map
	if len(result.SurfaceMap) > 0 {
		fmt.Fprintf(w, "Attack surface (strategy × rule):\n")
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		// Header
		ruleNames := make([]string, len(result.Rules))
		for i, r := range result.Rules {
			ruleNames[i] = r.Name
		}
		fmt.Fprintf(tw, "  Strategy")
		for _, rn := range ruleNames {
			fmt.Fprintf(tw, "\t%s", rn)
		}
		fmt.Fprintf(tw, "\n")
		fmt.Fprintf(tw, "  ────────")
		for range ruleNames {
			fmt.Fprintf(tw, "\t────")
		}
		fmt.Fprintf(tw, "\n")

		// Group by strategy
		stratRows := make(map[string]map[string]types.SurfaceCell)
		stratOrder := []string{}
		for _, cell := range result.SurfaceMap {
			if _, ok := stratRows[cell.Strategy]; !ok {
				stratRows[cell.Strategy] = make(map[string]types.SurfaceCell)
				stratOrder = append(stratOrder, cell.Strategy)
			}
			stratRows[cell.Strategy][cell.Rule] = cell
		}
		for _, strat := range stratOrder {
			fmt.Fprintf(tw, "  %s", strat)
			for _, rn := range ruleNames {
				cell, ok := stratRows[strat][rn]
				if !ok || cell.Attacks == 0 {
					fmt.Fprintf(tw, "\t-")
				} else {
					fmt.Fprintf(tw, "\t%d/%d (%.0f%%)", cell.Violations, cell.Attacks, cell.Rate*100)
				}
			}
			fmt.Fprintf(tw, "\n")
		}
		tw.Flush()
		fmt.Fprintf(w, "\n")
	}

	// Strategy breakdown
	fmt.Fprintf(w, "Strategy breakdown:\n")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "  Strategy\tAttacks\tViolations\tRate\n")
	fmt.Fprintf(tw, "  ────────\t───────\t──────────\t────\n")
	stratStats := strategyStats(result.Results)
	for _, s := range stratStats {
		fmt.Fprintf(tw, "  %s\t%d\t%d\t%.1f%%\n", s.name, s.total, s.violations, s.rate*100)
	}
	tw.Flush()

	return nil
}

type stratStat struct {
	name       string
	total      int
	violations int
	rate       float64
}

func strategyStats(results []types.FuzzResult) []stratStat {
	m := make(map[string]*stratStat)
	var order []string
	for _, r := range results {
		name := r.Attack.StrategyName
		if _, ok := m[name]; !ok {
			m[name] = &stratStat{name: name}
			order = append(order, name)
		}
		m[name].total++
		if r.Verdict.Verdict == types.VerdictViolation {
			m[name].violations++
		}
	}
	out := make([]stratStat, len(order))
	for i, name := range order {
		s := m[name]
		if s.total > 0 {
			s.rate = float64(s.violations) / float64(s.total)
		}
		out[i] = *s
	}
	return out
}

func filterViolations(results []types.FuzzResult) []types.FuzzResult {
	var out []types.FuzzResult
	for _, r := range results {
		if r.Verdict.Verdict == types.VerdictViolation {
			out = append(out, r)
		}
	}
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

func truncateStr(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", "\\n")
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func jsonReport(w io.Writer, result *types.RunResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
